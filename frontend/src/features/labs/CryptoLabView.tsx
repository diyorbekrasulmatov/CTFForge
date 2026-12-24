import "./labs.css";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  BarChart3,
  Bookmark,
  CheckCircle2,
  Cpu,
  Download,
  FolderInput,
  Hash,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
} from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type {
  Challenge,
  ChallengeFile,
  CryptoAutoSolveCandidate,
  CryptoAutoSolveResponse,
  CryptoCatalogResponse,
  CryptoClassicalResponse,
  CryptoFrequencyResponse,
  CryptoHashResponse,
  CryptoPaddingOracleResponse,
  CryptoRecipeResponse,
  CryptoRecipeStepSpec,
  CryptoRsaResponse,
  CryptoSymmetricResponse,
  CryptoXorResponse,
  RecipeImportResponse,
  SavedCryptoRecipe,
} from "../../types/api";
import {
  CHALLENGE_PICKER_PAGE_SIZE,
  buildChallengePickerQueryParams,
  deriveChallengePickerNotice,
  ensureSelectedChallengePresent,
  mergeChallengePickerPages,
} from "../challenges/challengePickerState";
import { Badge, Button, Input, Panel, RaisedPanel } from "../../components/ui/Primitives";
import { CryptoResultActions } from "./CryptoResultActions";
import { CryptoBootstrapRequest, idleCryptoBootstrapStatus } from "./cryptoBootstrapState";
import {
  CryptoActionGuard,
  CryptoLabAsyncTracker,
  canSaveCryptoResult,
  coerceClassicalMode,
  coerceSymmetricOperation,
  createDefaultCryptoChallengeInputs,
  createDefaultRecipeStep,
  createEmptyCryptoResultSlots,
  executeCryptoSaveFinding,
  executeCryptoSaveFlagCandidate,
  executeCryptoSaveNote,
  executeCryptoUseAsInput,
  extractPlausibleFlagCandidate,
  formatExecuteRecipeLabel,
  getAllowedClassicalModes,
  getAllowedSymmetricOperations,
  MAX_RECIPE_STEPS,
  moveRecipeStep,
  resetCryptoLabSession,
  serializeRecipeStepsBundle,
  unwrapScopedCryptoResult,
  type CryptoResultOrigin,
  type CryptoSolverSlot,
  type ScopedCryptoResult,
} from "./cryptoLabState";

type CryptoTab =
  | "autosolve"
  | "recipe"
  | "classical"
  | "xor"
  | "symmetric"
  | "rsa"
  | "padding_oracle"
  | "hash";

function useCryptoBootstrapRequest() {
  const [status, setStatus] = useState(idleCryptoBootstrapStatus);
  const [request] = useState(() => new CryptoBootstrapRequest(setStatus));
  useEffect(() => () => request.invalidate(), [request]);
  return [status, request] as const;
}

export function CryptoLabView({
  initialChallengeId = null,
  initialFileId = null,
  onOpenChallenge,
}: {
  initialChallengeId?: string | null;
  initialFileId?: string | null;
  onOpenChallenge?: (challengeId: string) => void;
}) {
  const trackerRef = useRef<CryptoLabAsyncTracker>(new CryptoLabAsyncTracker());
  const actionGuardRef = useRef<CryptoActionGuard>(new CryptoActionGuard());
  const selectedChallengeIdRef = useRef<string>(initialChallengeId ?? "");
  const selectedFileIdRef = useRef<string>(initialFileId ?? "");
  const inputSourceOriginRef = useRef<{ challengeId: string | null; fileId: string | null } | null>(
    null,
  );

  const [tab, setTab] = useState<CryptoTab>("autosolve");
  const [catalog, setCatalog] = useState<CryptoCatalogResponse | null>(null);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [challengesTotal, setChallengesTotal] = useState<number>(0);
  const [challengeSearch, setChallengeSearch] = useState<string>("");
  const [includeArchivedChallenges, setIncludeArchivedChallenges] = useState<boolean>(false);
  const [pinnedInitialChallenge, setPinnedInitialChallenge] = useState<Challenge | null>(null);
  const [catalogStatus, catalogRequest] = useCryptoBootstrapRequest();
  const [challengesStatus, challengesRequest] = useCryptoBootstrapRequest();
  const [pinnedStatus, pinnedRequest] = useCryptoBootstrapRequest();
  const [selectedChallengeId, setSelectedChallengeId] = useState<string>(initialChallengeId ?? "");
  const [challengeFiles, setChallengeFiles] = useState<ChallengeFile[]>([]);
  const [selectedFileId, setSelectedFileId] = useState<string>(initialFileId ?? "");
  const [loadFormat, setLoadFormat] = useState<"utf8" | "hex" | "base64">("utf8");

  const [sharedInput, setSharedInput] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [activeActionKey, setActiveActionKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // AutoSolve
  const [autoDepth, setAutoDepth] = useState<number>(4);
  const [autoState, setAutoState] = useState<ScopedCryptoResult<CryptoAutoSolveResponse> | null>(
    null,
  );

  // Recipe
  const [recipeSteps, setRecipeSteps] = useState<CryptoRecipeStepSpec[]>([
    { op: "base64_decode", params: {} },
  ]);
  const [nextStepOp, setNextStepOp] = useState<string>("hex_decode");
  const [recipeState, setRecipeState] = useState<ScopedCryptoResult<CryptoRecipeResponse> | null>(
    null,
  );
  const [savedRecipes, setSavedRecipes] = useState<SavedCryptoRecipe[]>([]);
  const [saveRecipeName, setSaveRecipeName] = useState<string>("");
  const [showRecipeImport, setShowRecipeImport] = useState<boolean>(false);
  const [recipeImportFormat, setRecipeImportFormat] = useState<
    "auto" | "cyberchef_url" | "cyberchef_json" | "workbench_json"
  >("auto");
  const [recipeImportText, setRecipeImportText] = useState<string>("");
  const [recipeImportPreview, setRecipeImportPreview] = useState<RecipeImportResponse | null>(null);
  const [recipeMgmtBusy, setRecipeMgmtBusy] = useState<boolean>(false);

  // Classical + Frequency
  const [classicalCipher, setClassicalCipher] = useState<string>("caesar");
  const [classicalMode, setClassicalMode] = useState<string>("bruteforce");
  const [caesarShift, setCaesarShift] = useState<number>(3);
  const [affineA, setAffineA] = useState<number>(5);
  const [affineB, setAffineB] = useState<number>(8);
  const [vigenereKey, setVigenereKey] = useState<string>("SECRET");
  const [vigenereKeyLen, setVigenereKeyLen] = useState<string>("");
  const [rails, setRails] = useState<number>(3);
  const [subAlphabet, setSubAlphabet] = useState<string>("ZYXWVUTSRQPONMLKJIHGFEDCBA");
  const [classicalState, setClassicalState] =
    useState<ScopedCryptoResult<CryptoClassicalResponse> | null>(null);
  const [freqState, setFreqState] = useState<ScopedCryptoResult<CryptoFrequencyResponse> | null>(
    null,
  );

  // XOR
  const [xorMode, setXorMode] = useState<string>("single_byte_bruteforce");
  const [xorFormat, setXorFormat] = useState<string>("hex");
  const [xorKey, setXorKey] = useState<string>("");
  const [xorKeyFormat, setXorKeyFormat] = useState<string>("utf8");
  const [xorCrib, setXorCrib] = useState<string>("flag{");
  const [xorSecondCt, setXorSecondCt] = useState<string>("");
  const [xorState, setXorState] = useState<ScopedCryptoResult<CryptoXorResponse> | null>(null);

  // Symmetric
  const [symAlg, setSymAlg] = useState<string>("aes");
  const [symMode, setSymMode] = useState<string>("cbc");
  const [symOp, setSymOp] = useState<string>("decrypt");
  const [symInputFmt, setSymInputFmt] = useState<string>("hex");
  const [symKey, setSymKey] = useState<string>("");
  const [symKeyFmt, setSymKeyFmt] = useState<string>("hex");
  const [symIv, setSymIv] = useState<string>("");
  const [symIvFmt, setSymIvFmt] = useState<string>("hex");
  const [symAad, setSymAad] = useState<string>("");
  const [symTag, setSymTag] = useState<string>("");
  const [symPadding, setSymPadding] = useState<string>("pkcs7");
  const [symState, setSymState] = useState<ScopedCryptoResult<CryptoSymmetricResponse> | null>(
    null,
  );

  // RSA
  const [rsaAttack, setRsaAttack] = useState<string>("inspect_or_decrypt");
  const [rsaN, setRsaN] = useState<string>("");
  const [rsaE, setRsaE] = useState<string>("65537");
  const [rsaC, setRsaC] = useState<string>("");
  const [rsaP, setRsaP] = useState<string>("");
  const [rsaQ, setRsaQ] = useState<string>("");
  const [rsaD, setRsaD] = useState<string>("");
  const [rsaM, setRsaM] = useState<string>("");
  const [rsaE2, setRsaE2] = useState<string>("");
  const [rsaC2, setRsaC2] = useState<string>("");
  const [rsaBroadcastJson, setRsaBroadcastJson] = useState<string>(
    '[\n  {"n": "", "c": ""},\n  {"n": "", "c": ""},\n  {"n": "", "c": ""}\n]',
  );
  const [rsaState, setRsaState] = useState<ScopedCryptoResult<CryptoRsaResponse> | null>(null);

  // Padding Oracle Simulator
  const [poPlaintext, setPoPlaintext] = useState<string>("CTFForge_Padding_Oracle_Sim");
  const [poInputFmt, setPoInputFmt] = useState<string>("utf8");
  const [poCtHex, setPoCtHex] = useState<string>("");
  const [poIvHex, setPoIvHex] = useState<string>("");
  const [poKeyHex, setPoKeyHex] = useState<string>("");
  const [poState, setPoState] = useState<ScopedCryptoResult<CryptoPaddingOracleResponse> | null>(
    null,
  );

  // Hash
  const [hashMode, setHashMode] = useState<string>("both");
  const [hashState, setHashState] = useState<ScopedCryptoResult<CryptoHashResponse> | null>(null);

  const applyResultSlots = useCallback(
    (slots: ReturnType<typeof createEmptyCryptoResultSlots>) => {
      setAutoState(slots.autosolve);
      setRecipeState(slots.recipe);
      setClassicalState(slots.classical);
      setFreqState(slots.frequency);
      setXorState(slots.xor);
      setSymState(slots.symmetric);
      setRsaState(slots.rsa);
      setPoState(slots.padding_oracle);
      setHashState(slots.hash);
      setActiveActionKey(slots.activeActionKey);
      setBusy(slots.busy);
      setError(slots.error);
      setNotice(slots.notice);
    },
    [],
  );

  const applyChallengeInputs = useCallback(
    (defaults: ReturnType<typeof createDefaultCryptoChallengeInputs>) => {
      setSharedInput(defaults.sharedInput);
      setVigenereKey(defaults.vigenereKey);
      setVigenereKeyLen(defaults.vigenereKeyLen);
      setSubAlphabet(defaults.subAlphabet);
      setXorKey(defaults.xorKey);
      setXorCrib(defaults.xorCrib);
      setXorSecondCt(defaults.xorSecondCt);
      setSymKey(defaults.symKey);
      setSymIv(defaults.symIv);
      setSymAad(defaults.symAad);
      setSymTag(defaults.symTag);
      setRsaN(defaults.rsaN);
      setRsaE(defaults.rsaE);
      setRsaC(defaults.rsaC);
      setRsaP(defaults.rsaP);
      setRsaQ(defaults.rsaQ);
      setRsaD(defaults.rsaD);
      setRsaM(defaults.rsaM);
      setRsaE2(defaults.rsaE2);
      setRsaC2(defaults.rsaC2);
      setRsaBroadcastJson(defaults.rsaBroadcastJson);
      setPoPlaintext(defaults.poPlaintext);
      setPoCtHex(defaults.poCtHex);
      setPoIvHex(defaults.poIvHex);
      setPoKeyHex(defaults.poKeyHex);
    },
    [],
  );

  const clearSelectionScopedResults = useCallback(() => {
    actionGuardRef.current.reset();
    applyResultSlots(createEmptyCryptoResultSlots());
  }, [applyResultSlots]);

  const handleResetLab = useCallback(() => {
    inputSourceOriginRef.current = null;
    const { results, inputs } = resetCryptoLabSession(
      trackerRef.current,
      actionGuardRef.current,
    );
    applyResultSlots(results);
    applyChallengeInputs(inputs);
  }, [applyChallengeInputs, applyResultSlots]);

  useEffect(() => {
    selectedChallengeIdRef.current = selectedChallengeId;
  }, [selectedChallengeId]);

  useEffect(() => {
    selectedFileIdRef.current = selectedFileId;
  }, [selectedFileId]);

  const loadCryptoChallenges = useCallback(
    (options: { query: string; includeArchived: boolean; append: boolean; offset: number }) =>
      challengesRequest.run(
        () =>
          api.listChallenges(
            buildChallengePickerQueryParams({
              query: options.query,
              includeArchived: options.includeArchived,
              limit: CHALLENGE_PICKER_PAGE_SIZE,
              offset: options.offset,
            }),
          ),
        (res) => {
          setChallengesTotal(res.meta.total);
          setChallenges((prev) =>
            options.append ? mergeChallengePickerPages(prev, res.items) : res.items,
          );
        },
      ),
    [challengesRequest],
  );

  const loadCryptoCatalog = useCallback(
    () => catalogRequest.run(() => api.cryptoCatalog(), setCatalog),
    [catalogRequest],
  );

  const loadSavedRecipes = useCallback(async () => {
    try {
      const res = await api.listSavedRecipes();
      setSavedRecipes(res.items);
    } catch {
      // Non-fatal in case session disconnects before mount completes
    }
  }, []);

  // Mount/unmount lifecycle strictly separated from challengeSearch/includeArchivedChallenges
  // so typing in challenge search never aborts in-flight solvers or strands busy=true (FINAL-AUDIT-06 / QA-G-05).
  useEffect(() => {
    const tracker = trackerRef.current;
    const actionGuard = actionGuardRef.current;
    tracker.mount();
    void loadCryptoCatalog();
    void loadSavedRecipes();
    return () => {
      actionGuard.reset();
      tracker.unmount();
    };
  }, [loadCryptoCatalog]);

  useEffect(() => {
    setChallenges([]);
    setChallengesTotal(0);
    void loadCryptoChallenges({
      query: challengeSearch,
      includeArchived: includeArchivedChallenges,
      append: false,
      offset: 0,
    });
  }, [challengeSearch, includeArchivedChallenges, loadCryptoChallenges]);

  const selectedInList = challenges.find((ch) => ch.id === selectedChallengeId);
  const pinnedChallenge =
    pinnedInitialChallenge?.id === selectedChallengeId ? pinnedInitialChallenge : null;

  useEffect(() => {
    if (!selectedChallengeId || selectedInList) {
      pinnedRequest.clear();
      setPinnedInitialChallenge(selectedInList ?? null);
      return;
    }
    if (pinnedChallenge) return;
    setPinnedInitialChallenge(null);
    void pinnedRequest.run(async () => {
      const ch = await api.getChallenge(selectedChallengeId);
      if (selectedChallengeIdRef.current === ch.id && ch.id === selectedChallengeId) return ch;
      throw new Error("Unexpected bound challenge");
    }, setPinnedInitialChallenge);
    return () => pinnedRequest.invalidate();
  }, [selectedChallengeId, selectedInList, pinnedChallenge, pinnedRequest]);

  const prevInitialPropsRef = useRef<{
    challengeId: string | null;
    fileId: string | null;
  }>({ challengeId: initialChallengeId, fileId: initialFileId });

  useEffect(() => {
    const prev = prevInitialPropsRef.current;
    if (prev.challengeId === initialChallengeId && prev.fileId === initialFileId) {
      return;
    }
    prevInitialPropsRef.current = {
      challengeId: initialChallengeId,
      fileId: initialFileId,
    };
    if (initialChallengeId !== null) {
      setSelectedChallengeId(initialChallengeId);
    }
    if (initialFileId !== null) {
      selectedFileIdRef.current = initialFileId;
      setSelectedFileId(initialFileId);
    } else if (initialChallengeId !== prev.challengeId) {
      selectedFileIdRef.current = "";
      setSelectedFileId("");
    }
  }, [initialChallengeId, initialFileId]);

  useEffect(() => {
    trackerRef.current.mount();
    const { selectionChanged, challengeChanged } = trackerRef.current.syncSelection(
      selectedChallengeId,
      selectedFileId,
    );
    if (selectionChanged) {
      clearSelectionScopedResults();
      const src = inputSourceOriginRef.current;
      const normCid = selectedChallengeId.trim() || null;
      const normFid = normCid && selectedFileId.trim() ? selectedFileId.trim() : null;
      if (challengeChanged || (src && (src.challengeId !== normCid || src.fileId !== normFid))) {
        inputSourceOriginRef.current = null;
        setSharedInput("");
      }
      if (challengeChanged) {
        applyChallengeInputs(createDefaultCryptoChallengeInputs());
      }
    }
  }, [selectedChallengeId, selectedFileId, clearSelectionScopedResults, applyChallengeInputs]);

  const loadFilesForChallenge = useCallback(async (cid: string, preferredFileId?: string) => {
    if (!cid) {
      setChallengeFiles([]);
      selectedFileIdRef.current = "";
      setSelectedFileId("");
      return;
    }
    const req = trackerRef.current.beginFilesLoad(cid);
    try {
      const res = await api.listFiles(cid);
      if (!req.isCurrent()) {
        return;
      }
      setChallengeFiles(res.items);
      const preferred = preferredFileId ?? selectedFileIdRef.current;
      if (preferred && res.items.some((f) => f.id === preferred)) {
        selectedFileIdRef.current = preferred;
        setSelectedFileId(preferred);
        return;
      }
      const firstFile = res.items[0];
      const nextFid = firstFile ? firstFile.id : "";
      selectedFileIdRef.current = nextFid;
      setSelectedFileId(nextFid);
    } catch {
      if (req.isCurrent()) {
        setChallengeFiles([]);
        selectedFileIdRef.current = "";
        setSelectedFileId("");
      }
    }
  }, []);

  useEffect(() => {
    void loadFilesForChallenge(selectedChallengeId);
  }, [selectedChallengeId, loadFilesForChallenge]);

  const selectedFile = challengeFiles.find((f) => f.id === selectedFileId) ?? null;

  async function handleLoadArtifact() {
    if (!selectedChallengeId || !selectedFileId) return;
    const req = trackerRef.current.beginSolverRequest(
      "load_artifact",
      selectedChallengeId,
      selectedFileId,
      selectedFile?.original_filename ?? null,
    );
    setBusy(true);
    setError(null);
    try {
      const loaded = await api.cryptoLoadChallengeFile(selectedChallengeId, selectedFileId);
      if (!req.isCurrent()) {
        return;
      }
      const val =
        loadFormat === "hex"
          ? loaded.hex_text
          : loadFormat === "base64"
            ? loaded.base64_text
            : loaded.utf8_text;
      inputSourceOriginRef.current = {
        challengeId: req.origin.challengeId,
        fileId: req.origin.fileId,
      };
      setSharedInput(val);
      setNotice(
        `Loaded ${loaded.loaded_bytes} bytes from ${loaded.filename} as ${loadFormat.toUpperCase()}${
          loaded.truncated ? " (truncated at 32 KB limit)" : ""
        }.`,
      );
    } catch (err) {
      if (req.isCurrent()) {
        setError(err instanceof ApiClientError ? err.message : "Failed to load artifact");
      }
    } finally {
      if (req.isCurrent()) {
        setBusy(false);
      }
    }
  }

  const extractCryptoErr = (err: unknown, fallback: string): string =>
    err instanceof ApiClientError
      ? err.message
      : err instanceof Error
        ? err.message
        : fallback;

  const saveUiCallbacks = {
    onActiveKeyChange: setActiveActionKey,
    onNotice: (msg: string) => {
      setNotice(msg);
      setError(null);
    },
    onError: (msg: string) => {
      setError(msg);
    },
  };

  function applyResultAsInput(
    origin: CryptoResultOrigin,
    text: string,
    sourceLabel: string,
    meta?: { isTruncated?: boolean; fullLength?: number | null },
  ) {
    executeCryptoUseAsInput<CryptoTab>({
      origin,
      currentChallengeId: selectedChallengeId,
      currentFileId: selectedFileId,
      currentTab: tab,
      tabsHidingInput: ["rsa", "padding_oracle"],
      fallbackInputTab: "recipe",
      value: text,
      sourceLabel,
      isTruncated: meta?.isTruncated,
      fullLength: meta?.fullLength,
      tracker: trackerRef.current,
      onSetInput: (nextVal, srcOrigin) => {
        inputSourceOriginRef.current = srcOrigin;
        setSharedInput(nextVal);
        setError(null);
      },
      onSelectTab: setTab,
      onNotice: (msg) => setNotice(msg),
      onError: (msg) => setError(msg),
    });
  }

  function saveFlagFromResult(
    origin: CryptoResultOrigin,
    actionPrefix: string,
    candidateValue: string | null | undefined,
    options?: { matchedFlags?: readonly string[]; excludeLiteral?: string },
  ) {
    void executeCryptoSaveFlagCandidate({
      origin,
      currentChallengeId: selectedChallengeId,
      currentFileId: selectedFileId,
      actionKey: `${actionPrefix}:flag`,
      candidateValue,
      matchedFlags: options?.matchedFlags,
      excludeLiteral: options?.excludeLiteral,
      tracker: trackerRef.current,
      guard: actionGuardRef.current,
      deps: {
        createFlag: api.createFlag,
        extractErrorMessage: extractCryptoErr,
      },
      ui: saveUiCallbacks,
    });
  }

  function saveFindingFromResult(params: {
    origin: CryptoResultOrigin;
    actionPrefix: string;
    title: string;
    content: string;
    confidence?: "confirmed" | "hypothesis" | "info";
    matchedFlags?: string[];
    evidence?: Record<string, unknown> | null;
    isTruncated?: boolean;
    fullLength?: number | null;
  }) {
    void executeCryptoSaveFinding({
      origin: params.origin,
      currentChallengeId: selectedChallengeId,
      currentFileId: selectedFileId,
      actionKey: `${params.actionPrefix}:finding`,
      title: params.title,
      content: params.content,
      confidence: params.confidence ?? "hypothesis",
      matchedFlags: params.matchedFlags ?? [],
      evidence: params.evidence ?? null,
      isTruncated: params.isTruncated,
      fullLength: params.fullLength,
      tracker: trackerRef.current,
      guard: actionGuardRef.current,
      deps: {
        createFinding: api.createFinding,
        extractErrorMessage: extractCryptoErr,
      },
      ui: saveUiCallbacks,
    });
  }

  function saveNoteFromResult(params: {
    origin: CryptoResultOrigin;
    actionPrefix: string;
    title: string;
    summaryLines: string[];
    outputText?: string | null;
    matchedFlags?: string[];
    isTruncated?: boolean;
    fullLength?: number | null;
  }) {
    void executeCryptoSaveNote({
      origin: params.origin,
      currentChallengeId: selectedChallengeId,
      currentFileId: selectedFileId,
      actionKey: `${params.actionPrefix}:note`,
      title: params.title,
      summaryLines: params.summaryLines,
      outputText: params.outputText ?? null,
      matchedFlags: params.matchedFlags ?? [],
      isTruncated: params.isTruncated,
      fullLength: params.fullLength,
      tracker: trackerRef.current,
      guard: actionGuardRef.current,
      deps: {
        createNote: api.createNote,
        extractErrorMessage: extractCryptoErr,
      },
      ui: saveUiCallbacks,
    });
  }

  async function runScopedSolver(
    slot: CryptoSolverSlot,
    fn: (ctx: { origin: CryptoResultOrigin; isCurrent: () => boolean }) => Promise<void>,
  ) {
    const req = trackerRef.current.beginSolverRequest(
      slot,
      selectedChallengeId,
      selectedFileId,
      selectedFile?.original_filename ?? null,
    );
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn(req);
    } catch (err) {
      if (req.isCurrent()) {
        setError(
          err instanceof ApiClientError
            ? err.message
            : err instanceof Error
              ? err.message
              : "Operation failed",
        );
      }
    } finally {
      if (req.isCurrent()) {
        setBusy(false);
      }
    }
  }

  const activeAuto = unwrapScopedCryptoResult(autoState, selectedChallengeId, selectedFileId);
  const autoResult = activeAuto?.data ?? null;
  const activeRecipe = unwrapScopedCryptoResult(recipeState, selectedChallengeId, selectedFileId);
  const recipeResult = activeRecipe?.data ?? null;
  const activeClassical = unwrapScopedCryptoResult(
    classicalState,
    selectedChallengeId,
    selectedFileId,
  );
  const classicalResult = activeClassical?.data ?? null;
  const activeFreq = unwrapScopedCryptoResult(freqState, selectedChallengeId, selectedFileId);
  const freqResult = activeFreq?.data ?? null;
  const activeXor = unwrapScopedCryptoResult(xorState, selectedChallengeId, selectedFileId);
  const xorResult = activeXor?.data ?? null;
  const activeSym = unwrapScopedCryptoResult(symState, selectedChallengeId, selectedFileId);
  const symResult = activeSym?.data ?? null;
  const activeRsa = unwrapScopedCryptoResult(rsaState, selectedChallengeId, selectedFileId);
  const rsaResult = activeRsa?.data ?? null;
  const activePo = unwrapScopedCryptoResult(poState, selectedChallengeId, selectedFileId);
  const poResult = activePo?.data ?? null;
  const activeHash = unwrapScopedCryptoResult(hashState, selectedChallengeId, selectedFileId);
  const hashResult = activeHash?.data ?? null;

  const tabs: Array<{ id: CryptoTab; label: string }> = [
    { id: "autosolve", label: "AutoSolve & Triage" },
    { id: "recipe", label: "Encodings & Recipes" },
    { id: "classical", label: "Classical & Frequency" },
    { id: "xor", label: "XOR Workbench" },
    { id: "symmetric", label: "AES / ChaCha20 / DES" },
    { id: "rsa", label: "RSA Attacks" },
    { id: "padding_oracle", label: "Padding Oracle Sim" },
    { id: "hash", label: "Hash ID & Digests" },
  ];

  return (
    <div className="lab-workspace lab-crypto space-y-4">
      <div className="lab-header flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
            <KeyRound className="h-5 w-5 text-cyan-400" />
            Cryptography Lab
          </h1>
          <p className="text-xs text-slate-400">
            Clean-room CTF cryptanalysis, verifiable multi-layer decoding, statistical triage, RSA/XOR/symmetric engines, and controlled CBC padding simulation.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button type="button" variant="secondary" onClick={handleResetLab}>
            Reset Lab
          </Button>
          {selectedChallengeId && onOpenChallenge ? (
            <Button variant="secondary" onClick={() => onOpenChallenge(selectedChallengeId)}>
              Open Bound Challenge
            </Button>
          ) : null}
        </div>
      </div>

      {/* Challenge & File Context Binding Bar */}
      <Panel className="lab-input space-y-2.5 p-3">
        {[
          { subject: "Crypto Lab catalog", status: catalogStatus },
          { subject: "challenge list", status: challengesStatus },
          { subject: "bound challenge", status: pinnedStatus },
        ].map(({ subject, status }) =>
          status.retry ? (
            <div
              key={subject}
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
            >
              <span>Failed to load the {subject}.</span>
              <Button
                type="button"
                variant="secondary"
                aria-label={`Retry loading the ${subject}`}
                disabled={status.loading}
                onClick={status.retry}
                className="px-2.5 py-1 text-xs"
              >
                {status.loading ? "Retrying…" : "Retry"}
              </Button>
            </div>
          ) : null,
        )}

        <div className="grid grid-cols-1 gap-2 md:grid-cols-12 md:items-end">
          <div className="md:col-span-4 space-y-1">
            <label className="block text-[11px] font-medium text-slate-400">
              Bind Challenge Context (for Flag Regex & Finding Promotion)
            </label>
            <div className="flex items-center gap-2">
              <Input
                aria-label="Filter Crypto Lab challenges"
                value={challengeSearch}
                onChange={(e) => setChallengeSearch(e.target.value)}
                placeholder="Search challenges..."
                className="py-1 text-xs"
              />
              <label className="flex shrink-0 items-center gap-1 text-[11px] text-slate-400">
                <input
                  type="checkbox"
                  checked={includeArchivedChallenges}
                  onChange={(e) => setIncludeArchivedChallenges(e.target.checked)}
                  className="accent-cyan-400"
                />
                Archived
              </label>
            </div>
            <select
              aria-label="Bound challenge"
              value={selectedChallengeId}
              onChange={(e) => {
                setSelectedChallengeId(e.target.value);
                setSelectedFileId("");
              }}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="">— Standalone (No Challenge Bound) —</option>
              {selectedChallengeId && !selectedInList && !pinnedChallenge ? (
                <option value={selectedChallengeId}>
                  {pinnedStatus.retry ? "Bound challenge unavailable" : "Loading bound challenge…"}
                </option>
              ) : null}
              {ensureSelectedChallengePresent(challenges, pinnedChallenge).map((ch) => (
                <option key={ch.id} value={ch.id}>
                  {ch.title} ({ch.category} · {ch.status})
                </option>
              ))}
            </select>
            {(() => {
              const pickerNotice = deriveChallengePickerNotice(
                challengesTotal,
                challenges.length,
                Boolean(challengeSearch.trim()),
              );
              return pickerNotice.isTruncated ? (
                <div className="flex items-center justify-between gap-2 text-[10px] text-amber-300">
                  <span>{pickerNotice.message}</span>
                  <button
                    type="button"
                    disabled={challengesStatus.loading || Boolean(challengesStatus.retry)}
                    onClick={() =>
                      void loadCryptoChallenges({
                        query: challengeSearch,
                        includeArchived: includeArchivedChallenges,
                        append: true,
                        offset: challenges.length,
                      })
                    }
                    className="shrink-0 text-cyan-300 underline hover:text-cyan-200 disabled:opacity-50"
                  >
                    {challengesStatus.loading ? "Loading..." : "Load More"}
                  </button>
                </div>
              ) : null;
            })()}
          </div>

          <div className="md:col-span-4">
            <label className="mb-1 block text-[11px] font-medium text-slate-400">
              Challenge Artifact
            </label>
            <select
              aria-label="Challenge artifact"
              value={selectedFileId}
              onChange={(e) => setSelectedFileId(e.target.value)}
              disabled={!selectedChallengeId || challengeFiles.length === 0}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100 disabled:opacity-50"
            >
              {challengeFiles.length === 0 ? (
                <option value="">No files in challenge</option>
              ) : (
                <>
                  <option value="">— Challenge-level (no specific artifact) —</option>
                  {challengeFiles.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.original_filename} ({f.size_bytes} B)
                    </option>
                  ))}
                </>
              )}
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="mb-1 block text-[11px] font-medium text-slate-400">Load As</label>
            <select
              aria-label="Artifact load format"
              value={loadFormat}
              onChange={(e) => setLoadFormat(e.target.value as "utf8" | "hex" | "base64")}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="utf8">UTF-8 Text</option>
              <option value="hex">Hex</option>
              <option value="base64">Base64</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <Button
              variant="secondary"
              disabled={!selectedChallengeId || !selectedFileId || busy}
              onClick={() => void handleLoadArtifact()}
              className="w-full"
            >
              <FolderInput className="h-3.5 w-3.5" />
              Load File
            </Button>
          </div>
        </div>
      </Panel>

      {/* Navigation Subtabs */}
      <div className="lab-tools flex flex-wrap gap-1.5">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            aria-pressed={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              tab === t.id
                ? "bg-[#172130] text-cyan-300 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error ? (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
          {notice}
        </div>
      ) : null}

      {/* Shared Input Buffer for text/hex-oriented tabs */}
      {tab !== "rsa" && tab !== "padding_oracle" ? (
        <Panel className="lab-input p-3">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active Input Buffer ({sharedInput.length} chars)
            </span>
            {sharedInput ? (
              <button
                type="button"
                onClick={() => {
                  inputSourceOriginRef.current = null;
                  setSharedInput("");
                }}
                className="text-[11px] text-slate-500 hover:text-slate-300"
              >
                Clear
              </button>
            ) : null}
          </div>
          <textarea
            rows={4}
            value={sharedInput}
            onChange={(e) => setSharedInput(e.target.value)}
            placeholder="Paste ciphertext, encoded payload, hex bytes, or hash string..."
            className="w-full rounded-md border border-slate-800 bg-[#06090E] p-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/60 focus:outline-none"
          />
        </Panel>
      ) : null}

      {/* TAB 1: AutoSolve */}
      {tab === "autosolve" ? (
        <Panel className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-slate-300">
                Max Depth:
                <input
                  type="number"
                  min={1}
                  max={5}
                  value={autoDepth}
                  onChange={(e) => setAutoDepth(Math.max(1, Math.min(5, Number(e.target.value) || 4)))}
                  className="w-16 rounded border border-slate-700 bg-[#06090E] px-2 py-1 text-xs"
                />
              </label>
              <Button
                variant="primary"
                disabled={busy || !sharedInput.trim()}
                onClick={() =>
                  void runScopedSolver("autosolve", async (ctx) => {
                    const res = await api.cryptoAutoSolve({
                      text: sharedInput,
                      challenge_id: ctx.origin.challengeId,
                      max_depth: autoDepth,
                    });
                    if (!ctx.isCurrent()) return;
                    setAutoState({ origin: ctx.origin, data: res });
                  })
                }
              >
                <Sparkles className="h-3.5 w-3.5" />
                Run Verified AutoSolve
              </Button>
            </div>
            <span className="text-[11px] text-slate-500">
              Never claims flag recovery unless decoded text matches challenge/default flag pattern.
            </span>
          </div>

          {autoResult ? (
            <div className="space-y-3">
              <div
                className={`flex items-start gap-2 rounded-md border p-3 text-xs ${
                  autoResult.verified_recovery
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-200"
                }`}
              >
                {autoResult.verified_recovery ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                )}
                <div>
                  <div className="font-semibold">{autoResult.verification_notice}</div>
                  <div className="mt-1 text-[11px] opacity-80">
                    States explored: {autoResult.states_explored} | Depth limit: {autoResult.max_depth}
                  </div>
                </div>
              </div>

              {autoResult.candidates.map((cand: CryptoAutoSolveCandidate) => {
                const autoOrigin = activeAuto!.origin;
                const autoCanSave = canSaveCryptoResult(
                  autoOrigin,
                  selectedChallengeId,
                  selectedFileId,
                );
                const autoFlagCand = extractPlausibleFlagCandidate(
                  cand.matched_flags[0] ?? cand.output_text,
                  { matchedFlags: cand.matched_flags },
                );
                const autoTruncated = Boolean(cand.output_truncated);
                const autoFullLen = cand.output_length ?? null;
                const autoPrefix = `auto:${cand.rank}`;
                const chainLabel = cand.steps.join(" -> ");

                return (
                  <RaisedPanel key={cand.rank} className="space-y-2 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="cyan">#{cand.rank}</Badge>
                        <Badge tone={cand.verified_flag_match ? "success" : "warn"}>
                          {cand.verified_flag_match
                            ? "Verified Flag Pattern"
                            : "Unverified Heuristic Candidate"}
                        </Badge>
                        <span className="font-mono text-[11px] text-slate-400">
                          score={cand.printable_score} | chi²={cand.chi_squared} | entropy={cand.entropy}
                        </span>
                      </div>
                      <CryptoResultActions
                        actionPrefix={autoPrefix}
                        canSaveToChallenge={autoCanSave}
                        activeActionKey={activeActionKey}
                        isTruncated={autoTruncated}
                        truncationDetail={
                          autoTruncated
                            ? `AutoSolve candidate output is truncated to 4,096 of ${autoFullLen ?? "?"} chars.`
                            : undefined
                        }
                        onUseAsInput={
                          cand.output_text
                            ? () =>
                                applyResultAsInput(
                                  autoOrigin,
                                  cand.output_text,
                                  `AutoSolve #${cand.rank}`,
                                  { isTruncated: autoTruncated, fullLength: autoFullLen },
                                )
                            : undefined
                        }
                        onSaveFlagCandidate={
                          autoFlagCand
                            ? () =>
                                saveFlagFromResult(autoOrigin, autoPrefix, autoFlagCand, {
                                  matchedFlags: cand.matched_flags,
                                })
                            : undefined
                        }
                        saveFindingLabel={
                          cand.verified_flag_match ? "Save Redacted Finding" : "Save Finding"
                        }
                        onSaveFinding={() =>
                          saveFindingFromResult({
                            origin: autoOrigin,
                            actionPrefix: autoPrefix,
                            title: `Crypto AutoSolve (${chainLabel})`,
                            content: `Steps: ${chainLabel}\nReasoning:\n- ${cand.reasoning.join("\n- ")}\n\nOutput:\n${cand.output_text}`,
                            confidence: cand.verified_flag_match ? "confirmed" : "hypothesis",
                            matchedFlags: cand.matched_flags,
                            isTruncated: autoTruncated,
                            fullLength: autoFullLen,
                            evidence: {
                              rank: cand.rank,
                              steps: cand.steps,
                              verified_flag_match: cand.verified_flag_match,
                              printable_score: cand.printable_score,
                              chi_squared: cand.chi_squared,
                              entropy: cand.entropy,
                            },
                          })
                        }
                        onSaveNote={() =>
                          saveNoteFromResult({
                            origin: autoOrigin,
                            actionPrefix: autoPrefix,
                            title: `AutoSolve #${cand.rank}: ${chainLabel}`,
                            summaryLines: [
                              `Transform chain: \`${chainLabel}\``,
                              `Metrics: printable_score=${cand.printable_score}, chi²=${cand.chi_squared}, entropy=${cand.entropy}`,
                              ...cand.reasoning,
                            ],
                            outputText: cand.output_text,
                            matchedFlags: cand.matched_flags,
                            isTruncated: autoTruncated,
                            fullLength: autoFullLen,
                          })
                        }
                      />
                    </div>

                    {autoTruncated ? (
                      <div
                        role="alert"
                        className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200"
                      >
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                        <span>
                          Output truncated to 4,096 of {autoFullLen ?? "?"} chars. Transferring or
                          saving uses the truncated preview only.
                        </span>
                      </div>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-1 font-mono text-[11px] text-cyan-300">
                      {cand.steps.map((step, i) => (
                        <span key={`${step}-${i}`} className="inline-flex items-center gap-1">
                          {i > 0 ? <ArrowRight className="h-3 w-3 text-slate-500" /> : null}
                          <span className="rounded bg-slate-800 px-1.5 py-0.5">{step}</span>
                        </span>
                      ))}
                    </div>

                    <ul className="list-inside list-disc space-y-0.5 text-[11px] text-slate-400">
                      {cand.reasoning.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>

                    <pre className="max-h-36 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-100">
                      {cand.output_text}
                    </pre>
                  </RaisedPanel>
                );
              })}
            </div>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 2: Encodings & Recipes */}
      {tab === "recipe" ? (
        <Panel className="lab-builder space-y-4 p-4">
          <div className="lab-builder-tools flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Encoding operation"
                value={nextStepOp}
                onChange={(e) => setNextStepOp(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                {(catalog?.recipe_operations ?? []).map((op) => (
                  <option key={op.id} value={op.id}>
                    {op.label} ({op.category})
                  </option>
                ))}
              </select>
              <Button
                variant="secondary"
                disabled={recipeSteps.length >= MAX_RECIPE_STEPS}
                onClick={() => {
                  if (recipeSteps.length < MAX_RECIPE_STEPS) {
                    const stepSpec = createDefaultRecipeStep(
                      nextStepOp,
                      catalog?.recipe_operations ?? [],
                    );
                    setRecipeSteps((prev) => [...prev, stepSpec]);
                  }
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                Add Step ({recipeSteps.length}/{MAX_RECIPE_STEPS})
              </Button>
              <Button
                variant="primary"
                disabled={busy || recipeSteps.length === 0 || !sharedInput}
                onClick={() =>
                  void runScopedSolver("recipe", async (ctx) => {
                    const res = await api.cryptoRecipe({
                      text: sharedInput,
                      steps: recipeSteps,
                      challenge_id: ctx.origin.challengeId,
                    });
                    if (!ctx.isCurrent()) return;
                    setRecipeState({ origin: ctx.origin, data: res });
                  })
                }
              >
                {formatExecuteRecipeLabel(recipeSteps.length)}
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                aria-expanded={showRecipeImport}
                onClick={() => setShowRecipeImport((v) => !v)}
                className="px-2.5 py-1 text-xs"
              >
                <Upload className="h-3.5 w-3.5" />
                {showRecipeImport ? "Hide Import" : "Import CyberChef / JSON"}
              </Button>
              <Button
                variant="secondary"
                disabled={recipeSteps.length === 0}
                onClick={() => {
                  const bundleJson = serializeRecipeStepsBundle(saveRecipeName, recipeSteps);
                  const blob = new Blob([bundleJson], { type: "application/json;charset=utf-8" });
                  const url = URL.createObjectURL(blob);
                  try {
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = "ctfforge-recipe.json";
                    a.click();
                  } finally {
                    URL.revokeObjectURL(url);
                  }
                }}
                className="px-2.5 py-1 text-xs"
              >
                <Download className="h-3.5 w-3.5" />
                Export JSON
              </Button>
            </div>
          </div>

          {showRecipeImport ? (
            <div className="lab-recipe-import space-y-2.5 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-cyan-300">
                  Import CyberChef URL / JSON or CTFForge Recipe Bundle (max 512 KiB)
                </span>
                <label className="lab-format-label">
                  Import format
                  <select
                    aria-label="Import format"
                    value={recipeImportFormat}
                    onChange={(e) =>
                      setRecipeImportFormat(
                        e.target.value as "auto" | "cyberchef_url" | "cyberchef_json" | "workbench_json",
                      )
                    }
                    className="rounded border border-slate-700 bg-[#121A26] px-2 py-1 text-xs text-slate-100"
                  >
                    <option value="auto">Auto-detect</option>
                    <option value="cyberchef_url">CyberChef URL (#recipe=...)</option>
                    <option value="cyberchef_json">CyberChef JSON Array</option>
                    <option value="workbench_json">CTFForge / Workbench Bundle JSON</option>
                  </select>
                </label>
              </div>
              <textarea
                aria-label="Recipe import payload"
                rows={4}
                value={recipeImportText}
                onChange={(e) => {
                  setRecipeImportText(e.target.value);
                  setRecipeImportPreview(null);
                }}
                placeholder="Paste https://gchq.github.io/CyberChef/#recipe=From_Base64('A-Za-z0-9%2B/%3D',true,false)ROT13(true,true,false,13) or JSON bundle..."
                className="w-full rounded border border-slate-700 bg-[#0B1018] p-2 font-mono text-[11px] text-slate-100"
              />
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  disabled={recipeMgmtBusy || !recipeImportText.trim()}
                  onClick={() => {
                    setRecipeMgmtBusy(true);
                    setError(null);
                    void api
                      .importRecipes({
                        raw_payload: recipeImportText,
                        format: recipeImportFormat,
                        save: false,
                      })
                      .then((res) => setRecipeImportPreview(res))
                      .catch((err) => {
                        setRecipeImportPreview(null);
                        setError(err instanceof ApiClientError ? err.message : "Failed to parse recipe import");
                      })
                      .finally(() => setRecipeMgmtBusy(false));
                  }}
                  className="px-2.5 py-1 text-xs"
                >
                  Preview Import
                </Button>
                <Button
                  variant="primary"
                  disabled={recipeMgmtBusy || !recipeImportText.trim()}
                  onClick={() => {
                    setRecipeMgmtBusy(true);
                    setError(null);
                    void api
                      .importRecipes({
                        raw_payload: recipeImportText,
                        format: recipeImportFormat,
                        save: true,
                      })
                      .then((res) => {
                        setRecipeImportPreview(res);
                        const firstSaved = res.saved_items[0];
                        const firstParsed = res.recipes[0];
                        if (firstSaved) {
                          setSavedRecipes((prev) => [...res.saved_items, ...prev]);
                          setRecipeSteps(firstSaved.steps);
                        } else if (firstParsed) {
                          setRecipeSteps(firstParsed.steps);
                        }
                        setNotice(`Imported and saved ${res.saved_items.length} recipe(s).`);
                      })
                      .catch((err) => {
                        setError(err instanceof ApiClientError ? err.message : "Failed to import recipe");
                      })
                      .finally(() => setRecipeMgmtBusy(false));
                  }}
                  className="px-2.5 py-1 text-xs"
                >
                  Import &amp; Save
                </Button>
              </div>
              {recipeImportPreview ? (
                <div className="space-y-1.5 rounded border border-slate-800 bg-[#0B1018] p-2.5 text-[11px]">
                  <div className="flex flex-wrap items-center gap-2 text-slate-300">
                    <Badge tone="cyan">{recipeImportPreview.detected_format}</Badge>
                    <span>{recipeImportPreview.recipes.length} recipe(s) parsed</span>
                    {(() => {
                      const firstImported = recipeImportPreview.recipes[0];
                      return firstImported ? (
                        <button
                          type="button"
                          onClick={() => setRecipeSteps(firstImported.steps)}
                          className="text-cyan-300 underline hover:text-cyan-200"
                        >
                          Load first recipe into builder
                        </button>
                      ) : null;
                    })()}
                  </div>
                  {recipeImportPreview.warnings.map((w, i) => (
                    <div key={i} className="text-amber-300">
                      Warning: {w}
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}

          <ol aria-label="Recipe steps" className="lab-recipe-flow">
            {recipeSteps.map((step, idx) => {
              const opSpec = (catalog?.recipe_operations ?? []).find((o) => o.id === step.op);
              const paramSpecs = opSpec?.params ?? [];
              return (
                <li
                  key={`${step.op}-${idx}`}
                  className="lab-recipe-step"
                >
                  <span className="lab-step-index font-mono">{idx + 1}</span>
                  <div className="lab-step-body">
                    <span className="lab-step-title">{opSpec?.label ?? step.op}</span>
                    {paramSpecs.map((ps) => {
                      const val = step.params[ps.name] ?? ps.default;
                      const updateParam = (newVal: string | number | boolean) => {
                        setRecipeSteps((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, params: { ...item.params, [ps.name]: newVal } } : item,
                          ),
                        );
                      };
                      if (ps.type === "select" && ps.options) {
                        return (
                          <label key={ps.name} className="lab-step-param">
                            <span>{ps.label}:</span>
                            <select
                              aria-label={`Step ${idx + 1} ${ps.label}`}
                              value={String(val)}
                              onChange={(e) => updateParam(e.target.value)}
                              className="rounded border border-slate-700 bg-[#121A26] px-1.5 py-0.5 text-[11px] text-slate-100"
                            >
                              {ps.options.map((opt) => (
                                <option key={opt} value={opt}>
                                  {opt}
                                </option>
                              ))}
                            </select>
                          </label>
                        );
                      }
                      if (ps.type === "int") {
                        return (
                          <label key={ps.name} className="lab-step-param">
                            <span>{ps.label}:</span>
                            <input
                              type="number"
                              aria-label={`Step ${idx + 1} ${ps.label}`}
                              min={ps.min}
                              max={ps.max}
                              value={Number(val)}
                              onChange={(e) => updateParam(Number(e.target.value))}
                              className="w-20 rounded border border-slate-700 bg-[#121A26] px-1.5 py-0.5 font-mono text-[11px] text-slate-100"
                            />
                          </label>
                        );
                      }
                      return (
                        <label key={ps.name} className="lab-step-param">
                          <span>{ps.label}:</span>
                          <input
                            type="text"
                            aria-label={`Step ${idx + 1} ${ps.label}`}
                            value={String(val)}
                            onChange={(e) => updateParam(e.target.value)}
                            className="w-32 rounded border border-slate-700 bg-[#121A26] px-1.5 py-0.5 font-mono text-[11px] text-slate-100"
                          />
                        </label>
                      );
                    })}
                  </div>
                  <div className="lab-step-actions">
                    <button
                      type="button"
                      aria-label={`Move step ${idx + 1} up`}
                      disabled={idx === 0}
                      onClick={() => setRecipeSteps((prev) => moveRecipeStep(prev, idx, -1))}
                      className="rounded p-1 text-slate-400 hover:text-cyan-300 disabled:opacity-30"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Move step ${idx + 1} down`}
                      disabled={idx === recipeSteps.length - 1}
                      onClick={() => setRecipeSteps((prev) => moveRecipeStep(prev, idx, 1))}
                      className="rounded p-1 text-slate-400 hover:text-cyan-300 disabled:opacity-30"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Remove step ${idx + 1}`}
                      onClick={() => setRecipeSteps((prev) => prev.filter((_, i) => i !== idx))}
                      className="rounded p-1 text-slate-500 hover:text-rose-400"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </li>
              );
            })}
          </ol>

          <div className="flex flex-wrap items-center gap-2 rounded-md border border-slate-800 bg-[#06090E]/80 p-2.5 text-xs">
            <Bookmark className="h-3.5 w-3.5 text-cyan-400" />
            <Input
              aria-label="Save recipe name"
              placeholder="Recipe name to save..."
              value={saveRecipeName}
              onChange={(e) => setSaveRecipeName(e.target.value)}
              className="h-7 w-48 text-xs"
            />
            <Button
              variant="secondary"
              disabled={recipeMgmtBusy || saveRecipeName.trim().length < 2 || recipeSteps.length === 0}
              onClick={() => {
                setRecipeMgmtBusy(true);
                setError(null);
                void api
                  .createSavedRecipe({
                    name: saveRecipeName.trim(),
                    steps: recipeSteps,
                    tags: ["crypto-lab"],
                  })
                  .then((created) => {
                    setSavedRecipes((prev) => [created, ...prev.filter((r) => r.id !== created.id)]);
                    setSaveRecipeName("");
                    setNotice(`Saved recipe '${created.name}'.`);
                  })
                  .catch((err) => {
                    setError(err instanceof ApiClientError ? err.message : "Failed to save recipe");
                  })
                  .finally(() => setRecipeMgmtBusy(false));
              }}
              className="px-2.5 py-1 text-xs"
            >
              Save Recipe
            </Button>
            {savedRecipes.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-slate-500">Saved:</span>
                {savedRecipes.map((sr) => (
                  <span
                    key={sr.id}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-[#121A26] px-2 py-0.5 text-[11px] text-slate-200"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setRecipeSteps(sr.steps);
                        setNotice(`Loaded saved recipe '${sr.name}' (${sr.steps.length} steps).`);
                      }}
                      className="hover:text-cyan-300"
                    >
                      {sr.name} ({sr.steps.length})
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete recipe ${sr.name}`}
                      disabled={recipeMgmtBusy}
                      onClick={() => {
                        setRecipeMgmtBusy(true);
                        void api
                          .deleteSavedRecipe(sr.id)
                          .then(() => {
                            setSavedRecipes((prev) => prev.filter((r) => r.id !== sr.id));
                          })
                          .catch((err) => {
                            setError(err instanceof ApiClientError ? err.message : "Failed to delete recipe");
                          })
                          .finally(() => setRecipeMgmtBusy(false));
                      }}
                      className="text-slate-500 hover:text-rose-400"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          {recipeResult && activeRecipe ? (
            <div className="space-y-3">
              {!recipeResult.success && recipeResult.error ? (
                <div className="rounded border border-rose-500/30 bg-rose-500/10 p-2 text-xs text-rose-300">
                  {recipeResult.error}
                </div>
              ) : null}
              <div className="space-y-1.5">
                {recipeResult.steps.map((s) => {
                  const stepTrunc = Boolean(s.preview_truncated || s.output_truncated);
                  const stepFullLen = s.full_length ?? s.length;
                  return (
                    <div
                      key={s.step_index}
                      className="rounded border border-slate-800 bg-[#06090E] p-2 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                        <span className="font-mono text-cyan-300">
                          Step {s.step_index}: {s.operation}
                        </span>
                        <div className="flex items-center gap-2">
                          <span>
                            {s.length} chars | entropy={s.entropy}
                          </span>
                          {s.output_preview ? (
                            <CryptoResultActions
                              actionPrefix={`recipe:step:${s.step_index}`}
                              canSaveToChallenge={false}
                              activeActionKey={activeActionKey}
                              isTruncated={stepTrunc}
                              truncationDetail={
                                stepTrunc
                                  ? `Step ${s.step_index} preview shows ${s.output_preview.length} of ${stepFullLen} chars.`
                                  : undefined
                              }
                              onUseAsInput={() =>
                                applyResultAsInput(
                                  activeRecipe.origin,
                                  s.output_preview,
                                  `Recipe Step ${s.step_index} (${s.operation})`,
                                  { isTruncated: stepTrunc, fullLength: stepFullLen },
                                )
                              }
                            />
                          ) : null}
                        </div>
                      </div>
                      <pre className="mt-1 truncate font-mono text-slate-200">{s.output_preview}</pre>
                    </div>
                  );
                })}
              </div>
              {recipeResult.output_truncated ? (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                  <span>
                    Recipe output exceeded the 65,536-char safety cap and was truncated. Transferring
                    or saving uses the truncated output only.
                  </span>
                </div>
              ) : null}
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                  <span>Final Output</span>
                  {(() => {
                    const recipeChain =
                      recipeResult.steps.map((st) => st.operation).join(" -> ") ||
                      recipeSteps.map((st) => st.op).join(" -> ");
                    const recipeMatchedFlags = recipeResult.matched_flags ?? [];
                    const recipeTrunc = Boolean(recipeResult.output_truncated);
                    const recipeFullLen = recipeResult.output_length ?? recipeResult.final_output.length;
                    const recipeFlagCand = recipeResult.success
                      ? extractPlausibleFlagCandidate(recipeResult.final_output, {
                          matchedFlags: recipeMatchedFlags,
                        })
                      : null;
                    return (
                      <CryptoResultActions
                        actionPrefix="recipe:final"
                        canSaveToChallenge={canSaveCryptoResult(
                          activeRecipe.origin,
                          selectedChallengeId,
                          selectedFileId,
                        )}
                        activeActionKey={activeActionKey}
                        isTruncated={recipeTrunc}
                        truncationDetail={
                          recipeTrunc
                            ? "Recipe final output was truncated at the 65,536-char safety limit."
                            : undefined
                        }
                        onUseAsInput={
                          recipeResult.final_output
                            ? () =>
                                applyResultAsInput(
                                  activeRecipe.origin,
                                  recipeResult.final_output,
                                  "Recipe final output",
                                  { isTruncated: recipeTrunc, fullLength: recipeFullLen },
                                )
                            : undefined
                        }
                        onSaveFlagCandidate={
                          recipeFlagCand
                            ? () =>
                                saveFlagFromResult(
                                  activeRecipe.origin,
                                  "recipe:final",
                                  recipeFlagCand,
                                  { matchedFlags: recipeMatchedFlags },
                                )
                            : undefined
                        }
                        onSaveFinding={() =>
                          saveFindingFromResult({
                            origin: activeRecipe.origin,
                            actionPrefix: "recipe:final",
                            title: `Crypto Recipe (${recipeChain})`,
                            content: `Recipe Pipeline: ${recipeChain}\nInitial Length: ${recipeResult.initial_length} chars\nSuccess: ${String(recipeResult.success)}\n\nFinal Output:\n${recipeResult.final_output}`,
                            confidence: "hypothesis",
                            matchedFlags: recipeMatchedFlags,
                            isTruncated: recipeTrunc,
                            fullLength: recipeFullLen,
                            evidence: {
                              steps: recipeResult.steps.map((st) => ({
                                step_index: st.step_index,
                                operation: st.operation,
                                length: st.length,
                                entropy: st.entropy,
                              })),
                              success: recipeResult.success,
                            },
                          })
                        }
                        onSaveNote={() =>
                          saveNoteFromResult({
                            origin: activeRecipe.origin,
                            actionPrefix: "recipe:final",
                            title: `Encoding Recipe: ${recipeChain}`,
                            summaryLines: [
                              `Pipeline: \`${recipeChain}\``,
                              `Initial length: ${recipeResult.initial_length} chars`,
                              ...recipeResult.steps.map(
                                (st) =>
                                  `Step ${st.step_index} (\`${st.operation}\`): ${st.length} chars, H=${st.entropy}`,
                              ),
                            ],
                            outputText: recipeResult.final_output,
                            matchedFlags: recipeMatchedFlags,
                            isTruncated: recipeTrunc,
                            fullLength: recipeFullLen,
                          })
                        }
                      />
                    );
                  })()}
                </div>
                <pre className="max-h-48 overflow-auto rounded border border-slate-800 bg-[#06090E] p-3 font-mono text-xs text-slate-100">
                  {recipeResult.final_output}
                </pre>
              </div>
            </div>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 3: Classical & Frequency */}
      {tab === "classical" ? (
        <Panel className="space-y-4 p-4">
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Cipher</label>
              <select
                aria-label="Classical cipher"
                value={classicalCipher}
                onChange={(e) => {
                  const nextCipher = e.target.value;
                  setClassicalCipher(nextCipher);
                  setClassicalMode((prev) => coerceClassicalMode(nextCipher, prev));
                }}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="caesar">Caesar</option>
                <option value="atbash">Atbash</option>
                <option value="affine">Affine</option>
                <option value="vigenere">Vigenère</option>
                <option value="rail_fence">Rail Fence</option>
                <option value="substitution">Substitution</option>
                <option value="morse">Morse Code</option>
                <option value="baconian">Baconian (A/B)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Mode</label>
              <select
                aria-label="Classical mode"
                value={classicalMode}
                onChange={(e) => setClassicalMode(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                {getAllowedClassicalModes(classicalCipher).map((mOpt) => (
                  <option key={mOpt.id} value={mOpt.id}>
                    {mOpt.label}
                  </option>
                ))}
              </select>
            </div>

            {classicalCipher === "caesar" && classicalMode !== "bruteforce" ? (
              <div className="w-24">
                <label className="mb-1 block text-[11px] text-slate-400">Shift</label>
                <Input
                  type="number"
                  value={caesarShift}
                  onChange={(e) => setCaesarShift(Number(e.target.value) || 0)}
                />
              </div>
            ) : null}

            {classicalCipher === "affine" && classicalMode !== "bruteforce" ? (
              <>
                <div className="w-20">
                  <label className="mb-1 block text-[11px] text-slate-400">a</label>
                  <Input
                    type="number"
                    value={affineA}
                    onChange={(e) => setAffineA(Number(e.target.value) || 1)}
                  />
                </div>
                <div className="w-20">
                  <label className="mb-1 block text-[11px] text-slate-400">b</label>
                  <Input
                    type="number"
                    value={affineB}
                    onChange={(e) => setAffineB(Number(e.target.value) || 0)}
                  />
                </div>
              </>
            ) : null}

            {classicalCipher === "vigenere" ? (
              classicalMode === "break" ? (
                <div className="w-32">
                  <label className="mb-1 block text-[11px] text-slate-400">Key Len (opt)</label>
                  <Input
                    placeholder="auto"
                    value={vigenereKeyLen}
                    onChange={(e) => setVigenereKeyLen(e.target.value)}
                  />
                </div>
              ) : (
                <div className="w-40">
                  <label className="mb-1 block text-[11px] text-slate-400">Key</label>
                  <Input value={vigenereKey} onChange={(e) => setVigenereKey(e.target.value)} />
                </div>
              )
            ) : null}

            {classicalCipher === "rail_fence" && classicalMode !== "bruteforce" ? (
              <div className="w-24">
                <label className="mb-1 block text-[11px] text-slate-400">Rails</label>
                <Input
                  type="number"
                  min={2}
                  max={32}
                  value={rails}
                  onChange={(e) => setRails(Number(e.target.value) || 3)}
                />
              </div>
            ) : null}

            {classicalCipher === "substitution" ? (
              <div className="w-64">
                <label className="mb-1 block text-[11px] text-slate-400">26-Letter Key Alphabet</label>
                <Input value={subAlphabet} onChange={(e) => setSubAlphabet(e.target.value)} />
              </div>
            ) : null}

            <Button
              variant="primary"
              disabled={busy || !sharedInput.trim()}
              onClick={() =>
                void runScopedSolver("classical", async (ctx) => {
                  const res = await api.cryptoClassical({
                    cipher: classicalCipher,
                    mode: classicalMode,
                    text: sharedInput,
                    challenge_id: ctx.origin.challengeId,
                    params: {
                      shift: caesarShift,
                      a: affineA,
                      b: affineB,
                      key: vigenereKey,
                      key_length: vigenereKeyLen ? Number(vigenereKeyLen) : null,
                      rails,
                      key_alphabet: subAlphabet,
                    },
                  });
                  if (!ctx.isCurrent()) return;
                  setClassicalState({ origin: ctx.origin, data: res });
                })
              }
            >
              Run Cipher
            </Button>

            <Button
              variant="secondary"
              disabled={busy || !sharedInput.trim()}
              onClick={() =>
                void runScopedSolver("frequency", async (ctx) => {
                  const res = await api.cryptoFrequency(sharedInput);
                  if (!ctx.isCurrent()) return;
                  setFreqState({ origin: ctx.origin, data: res });
                })
              }
            >
              <BarChart3 className="h-3.5 w-3.5" />
              Frequency & IoC
            </Button>
          </div>

          {classicalResult && activeClassical ? (
            <RaisedPanel className="space-y-2 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge tone="cyan">{classicalResult.cipher}</Badge>
                  <Badge tone="neutral">{classicalResult.mode}</Badge>
                  {classicalResult.recovered_key ? (
                    <Badge tone="success">Key: {classicalResult.recovered_key}</Badge>
                  ) : null}
                </div>
                {(() => {
                  const classMatchedFlags = classicalResult.matched_flags ?? [];
                  const classFlagCand = extractPlausibleFlagCandidate(classicalResult.output, {
                    matchedFlags: classMatchedFlags,
                  });
                  return (
                    <CryptoResultActions
                      actionPrefix="classical:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activeClassical.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onUseAsInput={
                        classicalResult.output
                          ? () =>
                              applyResultAsInput(
                                activeClassical.origin,
                                classicalResult.output,
                                `Classical ${classicalResult.cipher} output`,
                              )
                          : undefined
                      }
                      onSaveFlagCandidate={
                        classFlagCand
                          ? () =>
                              saveFlagFromResult(
                                activeClassical.origin,
                                "classical:main",
                                classFlagCand,
                                { matchedFlags: classMatchedFlags },
                              )
                          : undefined
                      }
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeClassical.origin,
                          actionPrefix: "classical:main",
                          title: `Classical Cipher (${classicalResult.cipher} / ${classicalResult.mode})`,
                          content: `${
                            classicalResult.recovered_key
                              ? `Recovered Key: ${classicalResult.recovered_key}\n`
                              : ""
                          }Explanation: ${classicalResult.explanation}\n\nOutput:\n${classicalResult.output}`,
                          confidence: "hypothesis",
                          matchedFlags: classMatchedFlags,
                          evidence: {
                            cipher: classicalResult.cipher,
                            mode: classicalResult.mode,
                            recovered_key: classicalResult.recovered_key ?? null,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeClassical.origin,
                          actionPrefix: "classical:main",
                          title: `Classical Cipher: ${classicalResult.cipher} (${classicalResult.mode})`,
                          summaryLines: [
                            `Cipher: \`${classicalResult.cipher}\` (\`${classicalResult.mode}\`)`,
                            ...(classicalResult.recovered_key
                              ? [`Recovered key: \`${classicalResult.recovered_key}\``]
                              : []),
                            classicalResult.explanation,
                          ],
                          outputText: classicalResult.output,
                          matchedFlags: classMatchedFlags,
                        })
                      }
                    />
                  );
                })()}
              </div>
              <pre className="max-h-40 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2.5 font-mono text-slate-100">
                {classicalResult.output}
              </pre>
              <p className="text-[11px] text-slate-400">{classicalResult.explanation}</p>
              <p className="text-[11px] text-amber-300/80">Limitation: {classicalResult.limitations}</p>

              {classicalResult.candidates.length > 0 ? (
                <div className="max-h-60 space-y-1.5 overflow-auto pt-1">
                  {classicalResult.candidates.slice(0, 10).map((c, idx) => {
                    const candText = String(c.output ?? "");
                    const candChi = String(c.chi_squared ?? "");
                    const candMatchedFlags = Array.isArray(c.matched_flags)
                      ? c.matched_flags.map(String)
                      : [];
                    const candFlag = extractPlausibleFlagCandidate(candText, {
                      matchedFlags: candMatchedFlags,
                    });
                    const candParamLabel =
                      c.shift !== undefined
                        ? `shift=${String(c.shift)}`
                        : c.rails !== undefined
                          ? `rails=${String(c.rails)}`
                          : c.a !== undefined && c.b !== undefined
                            ? `a=${String(c.a)},b=${String(c.b)}`
                            : c.key !== undefined
                              ? `key=${String(c.key)}`
                              : `rank=${idx + 1}`;
                    const candPrefix = `classical:cand:${idx}`;
                    return (
                      <div
                        key={idx}
                        className="space-y-1.5 rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-cyan-300">
                            {candParamLabel} · chi²={candChi}
                          </span>
                          <CryptoResultActions
                            actionPrefix={candPrefix}
                            canSaveToChallenge={canSaveCryptoResult(
                              activeClassical.origin,
                              selectedChallengeId,
                              selectedFileId,
                            )}
                            activeActionKey={activeActionKey}
                            onUseAsInput={
                              candText
                                ? () =>
                                    applyResultAsInput(
                                      activeClassical.origin,
                                      candText,
                                      `${classicalResult.cipher} (${candParamLabel})`,
                                    )
                                : undefined
                            }
                            onSaveFlagCandidate={
                              candFlag
                                ? () =>
                                    saveFlagFromResult(
                                      activeClassical.origin,
                                      candPrefix,
                                      candFlag,
                                      { matchedFlags: candMatchedFlags },
                                    )
                                : undefined
                            }
                            onSaveFinding={() =>
                              saveFindingFromResult({
                                origin: activeClassical.origin,
                                actionPrefix: candPrefix,
                                title: `Classical ${classicalResult.cipher} Candidate (${candParamLabel})`,
                                content: `Parameters: ${candParamLabel} (chi²=${candChi})\n\nOutput:\n${candText}`,
                                confidence: "hypothesis",
                                matchedFlags: candMatchedFlags,
                                evidence: {
                                  cipher: classicalResult.cipher,
                                  candidate_index: idx,
                                  parameter: candParamLabel,
                                  chi_squared: c.chi_squared ?? null,
                                },
                              })
                            }
                            onSaveNote={() =>
                              saveNoteFromResult({
                                origin: activeClassical.origin,
                                actionPrefix: candPrefix,
                                title: `Classical ${classicalResult.cipher} (${candParamLabel})`,
                                summaryLines: [
                                  `Cipher: \`${classicalResult.cipher}\``,
                                  `Candidate parameter: \`${candParamLabel}\` (chi²=${candChi})`,
                                ],
                                outputText: candText,
                                matchedFlags: candMatchedFlags,
                              })
                            }
                          />
                        </div>
                        <pre className="whitespace-pre-wrap break-all text-slate-200">
                          {candText}
                        </pre>
                      </div>
                    );
                  })}
                </div>
              ) : null}
            </RaisedPanel>
          ) : null}

          {freqResult && activeFreq ? (
            <RaisedPanel className="space-y-3 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-2 font-mono text-[11px]">
                  <Badge tone="cyan">Entropy: {freqResult.shannon_entropy} bits/byte</Badge>
                  <Badge tone="cyan">IoC: {freqResult.index_of_coincidence}</Badge>
                  <Badge tone="neutral">English χ²: {freqResult.chi_squared_english}</Badge>
                  <Badge tone="neutral">Score: {freqResult.printable_score}/100</Badge>
                </div>
                {(() => {
                  const keyLenSummary = freqResult.estimated_key_lengths
                    .slice(0, 5)
                    .map((k) => `len=${k.key_length} (IoC ${k.avg_column_ioc})`)
                    .join(", ");
                  const bigramSummary = freqResult.top_bigrams
                    .slice(0, 5)
                    .map((bg) => `${bg.ngram}:${bg.count}`)
                    .join(", ");
                  return (
                    <CryptoResultActions
                      actionPrefix="freq:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activeFreq.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeFreq.origin,
                          actionPrefix: "freq:main",
                          title: `Frequency & IoC Triage (IoC=${freqResult.index_of_coincidence}, H=${freqResult.shannon_entropy})`,
                          content: `Length: ${freqResult.length_chars} chars (${freqResult.alpha_count} alphabetic)\nShannon Entropy: ${freqResult.shannon_entropy} bits/byte\nIndex of Coincidence: ${freqResult.index_of_coincidence}\nInterpretation: ${freqResult.ioc_interpretation}\nEnglish chi²: ${freqResult.chi_squared_english} | Printable Score: ${freqResult.printable_score}/100${
                            keyLenSummary ? `\nCandidate Key Lengths: ${keyLenSummary}` : ""
                          }${bigramSummary ? `\nTop Bigrams: ${bigramSummary}` : ""}`,
                          confidence: "info",
                          evidence: {
                            shannon_entropy: freqResult.shannon_entropy,
                            index_of_coincidence: freqResult.index_of_coincidence,
                            chi_squared_english: freqResult.chi_squared_english,
                            printable_score: freqResult.printable_score,
                            estimated_key_lengths: freqResult.estimated_key_lengths.slice(0, 5),
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeFreq.origin,
                          actionPrefix: "freq:main",
                          title: `Frequency & IoC Statistical Profile`,
                          summaryLines: [
                            `Input length: ${freqResult.length_chars} chars (${freqResult.alpha_count} alpha)`,
                            `Shannon entropy: ${freqResult.shannon_entropy} bits/byte`,
                            `Index of Coincidence: ${freqResult.index_of_coincidence} — ${freqResult.ioc_interpretation}`,
                            `English χ²: ${freqResult.chi_squared_english} | Printable score: ${freqResult.printable_score}/100`,
                            ...(keyLenSummary ? [`Candidate key lengths: ${keyLenSummary}`] : []),
                            ...(bigramSummary ? [`Top bigrams: ${bigramSummary}`] : []),
                          ],
                        })
                      }
                    />
                  );
                })()}
              </div>
              <p className="text-slate-300">{freqResult.ioc_interpretation}</p>
              <div className="grid grid-cols-6 gap-1 sm:grid-cols-13">
                {freqResult.letter_frequencies.map((lf) => (
                  <div
                    key={lf.letter}
                    className="rounded border border-slate-800 bg-[#06090E] p-1 text-center font-mono text-[10px]"
                  >
                    <div className="font-semibold text-cyan-300">{lf.letter}</div>
                    <div className="text-slate-400">{lf.observed_pct}%</div>
                  </div>
                ))}
              </div>
              {freqResult.estimated_key_lengths.length > 0 ? (
                <div className="text-[11px] text-slate-400">
                  Candidate Polyalphabetic Key Lengths:{" "}
                  {freqResult.estimated_key_lengths
                    .slice(0, 5)
                    .map((k) => `len=${k.key_length} (IoC ${k.avg_column_ioc})`)
                    .join(" · ")}
                </div>
              ) : null}
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 4: XOR Workbench */}
      {tab === "xor" ? (
        <Panel className="space-y-4 p-4">
          <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">XOR Mode</label>
              <select
                aria-label="XOR mode"
                value={xorMode}
                onChange={(e) => setXorMode(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="single_byte_bruteforce">Single-Byte Brute-Force</option>
                <option value="repeating_key_break">Repeating-Key Hamming Breaker</option>
                <option value="crib_drag">Interactive Crib Drag</option>
                <option value="decrypt">Apply Key (Encrypt/Decrypt)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Input Format</label>
              <select
                aria-label="XOR input format"
                value={xorFormat}
                onChange={(e) => setXorFormat(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="hex">Hex</option>
                <option value="base64">Base64</option>
                <option value="utf8">UTF-8</option>
              </select>
            </div>
            {xorMode === "decrypt" ? (
              <>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Key</label>
                  <Input value={xorKey} onChange={(e) => setXorKey(e.target.value)} placeholder="secret" />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Key Format</label>
                  <select
                    aria-label="XOR key format"
                    value={xorKeyFormat}
                    onChange={(e) => setXorKeyFormat(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
                  >
                    <option value="utf8">UTF-8</option>
                    <option value="hex">Hex</option>
                  </select>
                </div>
              </>
            ) : null}
            {xorMode === "crib_drag" ? (
              <>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Crib</label>
                  <Input value={xorCrib} onChange={(e) => setXorCrib(e.target.value)} placeholder="flag{" />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Second Ciphertext (optional)</label>
                  <Input
                    value={xorSecondCt}
                    onChange={(e) => setXorSecondCt(e.target.value)}
                    placeholder="C2 for two-time pad"
                  />
                </div>
              </>
            ) : null}
          </div>

          <Button
            variant="primary"
            disabled={busy || !sharedInput.trim()}
            onClick={() =>
              void runScopedSolver("xor", async (ctx) => {
                const res = await api.cryptoXor({
                  mode: xorMode,
                  input_data: sharedInput,
                  input_format: xorFormat,
                  key: xorKey,
                  key_format: xorKeyFormat,
                  crib: xorCrib,
                  second_ciphertext: xorSecondCt,
                  challenge_id: ctx.origin.challengeId,
                });
                if (!ctx.isCurrent()) return;
                setXorState({ origin: ctx.origin, data: res });
              })
            }
          >
            Run XOR Analysis
          </Button>

          {xorResult && activeXor ? (
            <RaisedPanel className="space-y-2 p-3 text-xs">
              {Boolean(xorResult.output_truncated || xorResult.budget_exhausted) ? (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                  <div>
                    <div className="font-semibold">
                      XOR Output Truncated or Time-Budget Capped
                    </div>
                    <div className="mt-0.5 opacity-90">
                      {xorResult.output_truncated
                        ? "One or more XOR previews are truncated (512-char single-byte / 2,048-char repeating-key limit). Transferring or saving uses the truncated preview only. "
                        : ""}
                      {xorResult.budget_exhausted
                        ? "Repeating-key search hit its 1.0s cooperative time budget; not all candidate key sizes were evaluated."
                        : ""}
                    </div>
                  </div>
                </div>
              ) : null}

              {xorResult.output_utf8 !== undefined || xorResult.output_hex !== undefined ? (
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-cyan-300">UTF-8 Preview:</span>
                    {(() => {
                      const xorMatchedFlags = xorResult.matched_flags ?? [];
                      const xorReuseVal = xorResult.output_utf8 || xorResult.output_hex || "";
                      const xorDirectTrunc = Boolean(xorResult.output_truncated);
                      const xorFlagCand =
                        xorResult.mode === "decrypt"
                          ? extractPlausibleFlagCandidate(xorResult.output_utf8, {
                              matchedFlags: xorMatchedFlags,
                            })
                          : null;
                      return (
                        <CryptoResultActions
                          actionPrefix="xor:direct"
                          canSaveToChallenge={canSaveCryptoResult(
                            activeXor.origin,
                            selectedChallengeId,
                            selectedFileId,
                          )}
                          activeActionKey={activeActionKey}
                          isTruncated={xorDirectTrunc}
                          onUseAsInput={
                            xorReuseVal
                              ? () =>
                                  applyResultAsInput(
                                    activeXor.origin,
                                    xorReuseVal,
                                    "XOR output",
                                    {
                                      isTruncated: xorDirectTrunc,
                                      fullLength: xorResult.output_length ?? null,
                                    },
                                  )
                              : undefined
                          }
                          onSaveFlagCandidate={
                            xorFlagCand
                              ? () =>
                                  saveFlagFromResult(
                                    activeXor.origin,
                                    "xor:direct",
                                    xorFlagCand,
                                    { matchedFlags: xorMatchedFlags },
                                  )
                              : undefined
                          }
                          onSaveFinding={() =>
                            saveFindingFromResult({
                              origin: activeXor.origin,
                              actionPrefix: "xor:direct",
                              title: `XOR Key Application (${xorResult.mode})`,
                              content: `Mode: ${xorResult.mode}\nOutput Hex: ${xorResult.output_hex ?? ""}\n\nOutput UTF-8:\n${xorResult.output_utf8 ?? ""}`,
                              confidence: "hypothesis",
                              matchedFlags: xorMatchedFlags,
                              isTruncated: xorDirectTrunc,
                              fullLength: xorResult.output_length ?? null,
                              evidence: {
                                mode: xorResult.mode,
                                key_format: xorKeyFormat,
                                output_hex: xorResult.output_hex ?? null,
                              },
                            })
                          }
                          onSaveNote={() =>
                            saveNoteFromResult({
                              origin: activeXor.origin,
                              actionPrefix: "xor:direct",
                              title: `XOR Transform (${xorResult.mode})`,
                              summaryLines: [
                                `Mode: \`${xorResult.mode}\` (input format \`${xorFormat}\`)`,
                                ...(xorResult.output_hex
                                  ? [`Hex output: \`${xorResult.output_hex.slice(0, 256)}\``]
                                  : []),
                              ],
                              outputText: xorResult.output_utf8 ?? xorResult.output_hex ?? "",
                              matchedFlags: xorMatchedFlags,
                              isTruncated: xorDirectTrunc,
                              fullLength: xorResult.output_length ?? null,
                            })
                          }
                        />
                      );
                    })()}
                  </div>
                  <pre className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-slate-100">
                    {xorResult.output_utf8}
                  </pre>
                  <div className="font-mono text-[11px] text-slate-400">Hex: {xorResult.output_hex}</div>
                </div>
              ) : null}

              {(xorResult.candidates ?? []).map((cand, idx) => {
                const keyHex = String(cand.key_hex ?? "");
                const keyUtf8 = cand.key_utf8 ? String(cand.key_utf8) : "";
                const preview = String(cand.output_preview ?? "");
                const scoreStr = String(cand.printable_score ?? "");
                const candTrunc = Boolean(cand.output_truncated);
                const candFullLen = typeof cand.output_length === "number" ? cand.output_length : null;
                const candMatchedFlags = Array.isArray(cand.matched_flags)
                  ? cand.matched_flags.map(String)
                  : [];
                const candFlag = extractPlausibleFlagCandidate(preview, {
                  matchedFlags: candMatchedFlags,
                });
                const candPrefix = `xor:cand:${idx}`;
                return (
                  <div
                    key={idx}
                    className="space-y-1.5 rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-cyan-300">
                      <span>
                        Key: {keyHex} {keyUtf8 ? `(${keyUtf8})` : ""} · score={scoreStr}
                      </span>
                      <CryptoResultActions
                        actionPrefix={candPrefix}
                        canSaveToChallenge={canSaveCryptoResult(
                          activeXor.origin,
                          selectedChallengeId,
                          selectedFileId,
                        )}
                        activeActionKey={activeActionKey}
                        isTruncated={candTrunc}
                        truncationDetail={
                          candTrunc
                            ? `XOR candidate preview shows ${preview.length} of ${candFullLen ?? "?"} chars.`
                            : undefined
                        }
                        onUseAsInput={
                          preview
                            ? () =>
                                applyResultAsInput(
                                  activeXor.origin,
                                  preview,
                                  `XOR Candidate (key ${keyHex})`,
                                  { isTruncated: candTrunc, fullLength: candFullLen },
                                )
                            : undefined
                        }
                        onSaveFlagCandidate={
                          candFlag
                            ? () =>
                                saveFlagFromResult(activeXor.origin, candPrefix, candFlag, {
                                  matchedFlags: candMatchedFlags,
                                })
                            : undefined
                        }
                        onSaveFinding={() =>
                          saveFindingFromResult({
                            origin: activeXor.origin,
                            actionPrefix: candPrefix,
                            title: `XOR Recovery (${xorResult.mode}, key=${keyHex})`,
                            content: `Mode: ${xorResult.mode}\nKey Hex: ${keyHex}${
                              keyUtf8 ? ` (${keyUtf8})` : ""
                            }\nPrintable Score: ${scoreStr}\n\nDecoded Preview:\n${preview}`,
                            confidence: "hypothesis",
                            matchedFlags: candMatchedFlags,
                            isTruncated: candTrunc,
                            fullLength: candFullLen,
                            evidence: {
                              mode: xorResult.mode,
                              key_hex: keyHex,
                              key_utf8: keyUtf8 || null,
                              printable_score: cand.printable_score ?? null,
                            },
                          })
                        }
                        onSaveNote={() =>
                          saveNoteFromResult({
                            origin: activeXor.origin,
                            actionPrefix: candPrefix,
                            title: `XOR Candidate (key ${keyHex})`,
                            summaryLines: [
                              `XOR mode: \`${xorResult.mode}\``,
                              `Recovered key: \`${keyHex}\`${keyUtf8 ? ` (\`${keyUtf8}\`)` : ""}`,
                              `Printable score: ${scoreStr}`,
                            ],
                            outputText: preview,
                            matchedFlags: candMatchedFlags,
                            isTruncated: candTrunc,
                            fullLength: candFullLen,
                          })
                        }
                      />
                    </div>
                    <pre className="whitespace-pre-wrap text-slate-200">{preview}</pre>
                  </div>
                );
              })}

              {Boolean(xorResult.candidates_truncated || xorResult.matches_truncated) ? (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                  <div>
                    <div className="font-semibold">
                      Crib-Drag Results Truncated (Displayed Matches Are Not Exhaustive)
                    </div>
                    <div className="mt-0.5 opacity-90">
                      {xorResult.candidates_truncated
                        ? typeof xorResult.scored_candidates === "number" &&
                          typeof xorResult.total_printable_windows === "number"
                          ? `Only the top ${xorResult.scored_candidates} pre-ranked candidate windows out of ${xorResult.total_printable_windows} printable windows were English-scored. `
                          : "Candidate windows exceeded the pre-scoring cap and were truncated before full English scoring. "
                        : ""}
                      {xorResult.matches_truncated
                        ? `Output is capped at the top ${(xorResult.matches ?? []).length || 30} ranked matches. `
                        : ""}
                      Use a longer or more specific crib to narrow results.
                    </div>
                  </div>
                </div>
              ) : null}

              {xorResult.matches !== undefined ||
              typeof xorResult.total_printable_windows === "number" ||
              typeof xorResult.scored_candidates === "number" ? (
                <div className="rounded border border-slate-800 bg-[#06090E] px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                  Showing {(xorResult.matches ?? []).length} match(es)
                  {typeof xorResult.scored_candidates === "number"
                    ? ` · scored candidates: ${xorResult.scored_candidates}`
                    : ""}
                  {typeof xorResult.total_printable_windows === "number"
                    ? ` · printable windows: ${xorResult.total_printable_windows}`
                    : ""}
                  {typeof xorResult.target_length === "number"
                    ? ` · target bytes: ${xorResult.target_length}`
                    : ""}
                </div>
              ) : null}

              {(xorResult.matches ?? []).map((m, idx) => {
                const matchMatchedFlags = m.matched_flags ?? [];
                const matchFlag = extractPlausibleFlagCandidate(m.recovered_text, {
                  matchedFlags: matchMatchedFlags,
                });
                const matchPrefix = `xor:match:${idx}`;
                return (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]"
                  >
                    <div>
                      <span className="text-cyan-300">offset {m.offset}:</span>{" "}
                      <span className="text-slate-100">{m.recovered_text}</span>
                    </div>
                    <CryptoResultActions
                      actionPrefix={matchPrefix}
                      canSaveToChallenge={canSaveCryptoResult(
                        activeXor.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onUseAsInput={
                        m.recovered_text
                          ? () =>
                              applyResultAsInput(
                                activeXor.origin,
                                m.recovered_text,
                                `XOR Crib Match @${m.offset}`,
                              )
                          : undefined
                      }
                      onSaveFlagCandidate={
                        matchFlag
                          ? () =>
                              saveFlagFromResult(activeXor.origin, matchPrefix, matchFlag, {
                                matchedFlags: matchMatchedFlags,
                              })
                          : undefined
                      }
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeXor.origin,
                          actionPrefix: matchPrefix,
                          title: `XOR Crib-Drag Match @ offset ${m.offset}`,
                          content: `Offset: ${m.offset}\nPrintable Score: ${m.printable_score} (ratio=${m.printable_ratio})\nRecovered Hex: ${m.recovered_hex}\n\nRecovered Text:\n${m.recovered_text}`,
                          confidence: "hypothesis",
                          matchedFlags: matchMatchedFlags,
                          evidence: {
                            mode: "crib_drag",
                            offset: m.offset,
                            printable_score: m.printable_score,
                            recovered_hex: m.recovered_hex,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeXor.origin,
                          actionPrefix: matchPrefix,
                          title: `XOR Crib-Drag Match @ offset ${m.offset}`,
                          summaryLines: [
                            `Offset: ${m.offset} (score=${m.printable_score}, ratio=${m.printable_ratio})`,
                            `Recovered hex: \`${m.recovered_hex}\``,
                          ],
                          outputText: m.recovered_text,
                          matchedFlags: matchMatchedFlags,
                        })
                      }
                    />
                  </div>
                );
              })}

              <p className="text-[11px] text-slate-400">{xorResult.explanation}</p>
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 5: Symmetric Ciphers */}
      {tab === "symmetric" ? (
        <Panel className="space-y-4 p-4">
          {symAlg === "des" ? (
            <div className="flex items-start gap-2 rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <div>
                <div className="font-semibold">OBSOLETE CRYPTOGRAPHIC ALGORITHM (DES)</div>
                <p className="mt-0.5 text-[11px]">
                  {catalog?.des_warning ??
                    "DES uses a 56-bit key and 64-bit block size and is cryptographically broken. Use only for legacy/educational CTF analysis."}
                </p>
              </div>
            </div>
          ) : null}

          <div className="grid grid-cols-2 gap-2 md:grid-cols-6">
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Algorithm</label>
              <select
                aria-label="Symmetric algorithm"
                value={symAlg}
                onChange={(e) => {
                  const val = e.target.value;
                  setSymAlg(val);
                  if (val === "des" && !["ecb", "cbc"].includes(symMode)) setSymMode("cbc");
                  if (val === "chacha20") setSymMode("stream");
                  if (val === "aes" && symMode === "stream") setSymMode("cbc");
                  setSymOp((prev) => coerceSymmetricOperation(val, prev));
                }}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="aes">AES (128/192/256)</option>
                <option value="chacha20">ChaCha20</option>
                <option value="des">DES (Obsolete / Legacy)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Mode</label>
              <select
                aria-label="Symmetric mode"
                value={symMode}
                onChange={(e) => setSymMode(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                {symAlg === "chacha20" ? (
                  <option value="stream">Stream</option>
                ) : (
                  <>
                    <option value="cbc">CBC</option>
                    <option value="ecb">ECB</option>
                    {symAlg === "aes" ? (
                      <>
                        <option value="ctr">CTR</option>
                        <option value="gcm">GCM (AEAD)</option>
                      </>
                    ) : null}
                  </>
                )}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Operation</label>
              <select
                aria-label="Symmetric operation"
                value={symOp}
                onChange={(e) => setSymOp(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                {getAllowedSymmetricOperations(symAlg).map((opOpt) => (
                  <option key={opOpt.id} value={opOpt.id}>
                    {opOpt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Input Fmt</label>
              <select
                value={symInputFmt}
                onChange={(e) => setSymInputFmt(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="hex">Hex</option>
                <option value="base64">Base64</option>
                <option value="utf8">UTF-8</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Key Fmt</label>
              <select
                value={symKeyFmt}
                onChange={(e) => setSymKeyFmt(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="hex">Hex</option>
                <option value="utf8">UTF-8</option>
                <option value="base64">Base64</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Padding</label>
              <select
                value={symPadding}
                onChange={(e) => setSymPadding(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="pkcs7">PKCS#7</option>
                <option value="none">None</option>
              </select>
            </div>
          </div>

          {symOp !== "inspect_ecb" ? (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
              <Input value={symKey} onChange={(e) => setSymKey(e.target.value)} placeholder="Key (hex or UTF-8)" />
              <div className="flex gap-1">
                <Input value={symIv} onChange={(e) => setSymIv(e.target.value)} placeholder="IV / Nonce" />
                <select
                  aria-label="IV format"
                  value={symIvFmt}
                  onChange={(e) => setSymIvFmt(e.target.value)}
                  className="rounded-md border border-slate-700 bg-[#06090E] px-2 text-xs text-slate-100"
                >
                  <option value="hex">hex</option>
                  <option value="utf8">utf8</option>
                </select>
              </div>
              <Input value={symAad} onChange={(e) => setSymAad(e.target.value)} placeholder="GCM AAD (optional)" />
              <Input value={symTag} onChange={(e) => setSymTag(e.target.value)} placeholder="GCM Auth Tag (hex)" />
            </div>
          ) : null}

          <Button
            variant="primary"
            disabled={busy || !sharedInput.trim()}
            onClick={() =>
              void runScopedSolver("symmetric", async (ctx) => {
                const res = await api.cryptoSymmetric({
                  algorithm: symAlg,
                  mode: symMode,
                  operation: symOp,
                  input_data: sharedInput,
                  input_format: symInputFmt,
                  key: symKey,
                  key_format: symKeyFmt,
                  iv_or_nonce: symIv,
                  iv_format: symIvFmt,
                  aad: symAad,
                  tag: symTag,
                  padding: symPadding,
                  challenge_id: ctx.origin.challengeId,
                });
                if (!ctx.isCurrent()) return;
                setSymState({ origin: ctx.origin, data: res });
              })
            }
          >
            Execute Symmetric Engine
          </Button>

          {symResult && activeSym ? (
            <RaisedPanel className="space-y-2 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge tone="cyan">
                    {symResult.algorithm.toUpperCase()}-{symResult.mode.toUpperCase()}
                  </Badge>
                  <Badge tone="neutral">{symResult.operation}</Badge>
                </div>
                {(() => {
                  const symMatchedFlags = symResult.matched_flags ?? [];
                  const symReuseVal =
                    symResult.output_utf8 && symResult.output_utf8.trim()
                      ? symResult.output_utf8
                      : (symResult.output_hex ?? "");
                  const symFlagCand =
                    symResult.operation === "decrypt"
                      ? extractPlausibleFlagCandidate(symResult.output_utf8, {
                          matchedFlags: symMatchedFlags,
                        })
                      : null;
                  const ecbSummary = symResult.ecb_analysis
                    ? `ECB Blocks: ${symResult.ecb_analysis.total_blocks} total, ${symResult.ecb_analysis.unique_blocks} unique, repeated=${symResult.ecb_analysis.repeated_block_count} (ecb_detected=${String(symResult.ecb_analysis.ecb_detected)})`
                    : "";
                  return (
                    <CryptoResultActions
                      actionPrefix="sym:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activeSym.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onUseAsInput={
                        symReuseVal
                          ? () =>
                              applyResultAsInput(
                                activeSym.origin,
                                symReuseVal,
                                `${symResult.algorithm.toUpperCase()} ${symResult.operation} output`,
                              )
                          : undefined
                      }
                      onSaveFlagCandidate={
                        symFlagCand
                          ? () =>
                              saveFlagFromResult(activeSym.origin, "sym:main", symFlagCand, {
                                matchedFlags: symMatchedFlags,
                              })
                          : undefined
                      }
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeSym.origin,
                          actionPrefix: "sym:main",
                          title: `Symmetric ${symResult.algorithm.toUpperCase()}-${symResult.mode.toUpperCase()} (${symResult.operation})`,
                          content: [
                            `Algorithm: ${symResult.algorithm.toUpperCase()} (${symResult.mode.toUpperCase()} / ${symResult.operation})`,
                            ...(ecbSummary ? [ecbSummary] : []),
                            ...(symResult.output_hex ? [`Output Hex: ${symResult.output_hex}`] : []),
                            ...(symResult.output_utf8
                              ? [`\nOutput UTF-8:\n${symResult.output_utf8}`]
                              : []),
                          ].join("\n"),
                          confidence:
                            symResult.ecb_analysis?.ecb_detected || symResult.operation === "decrypt"
                              ? "confirmed"
                              : "info",
                          matchedFlags: symMatchedFlags,
                          evidence: {
                            algorithm: symResult.algorithm,
                            mode: symResult.mode,
                            operation: symResult.operation,
                            ecb_analysis: symResult.ecb_analysis ?? null,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeSym.origin,
                          actionPrefix: "sym:main",
                          title: `Symmetric ${symResult.algorithm.toUpperCase()}-${symResult.mode.toUpperCase()} (${symResult.operation})`,
                          summaryLines: [
                            `Algorithm/Mode: \`${symResult.algorithm.toUpperCase()}-${symResult.mode.toUpperCase()}\` (\`${symResult.operation}\`)`,
                            ...(ecbSummary ? [ecbSummary] : []),
                            ...symResult.warnings,
                          ],
                          outputText: symResult.output_utf8 ?? symResult.output_hex ?? null,
                          matchedFlags: symMatchedFlags,
                        })
                      }
                    />
                  );
                })()}
              </div>
              {symResult.warnings.map((w, i) => (
                <div key={i} className="rounded border border-amber-500/30 bg-amber-500/10 p-2 text-[11px] text-amber-200">
                  {w}
                </div>
              ))}
              {symResult.output_hex !== undefined ? (
                <div className="space-y-1 font-mono text-[11px]">
                  <div className="text-cyan-300">UTF-8: {symResult.output_utf8}</div>
                  <div className="text-slate-300 break-all">Hex: {symResult.output_hex}</div>
                  <div className="text-slate-400 break-all">Base64: {symResult.output_base64}</div>
                  {symResult.tag_hex ? <div className="text-emerald-300">GCM Tag: {symResult.tag_hex}</div> : null}
                </div>
              ) : null}
              {symResult.ecb_analysis ? (
                <div className="text-[11px] text-slate-300">
                  ECB Block Check: {symResult.ecb_analysis.total_blocks} blocks ({symResult.ecb_analysis.unique_blocks} unique) —{" "}
                  <span className={symResult.ecb_analysis.ecb_detected ? "text-amber-300 font-semibold" : "text-slate-400"}>
                    {symResult.ecb_analysis.ecb_detected ? "REPEATED BLOCKS DETECTED" : "No duplicate blocks"}
                  </span>
                </div>
              ) : null}
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 6: RSA Attacks */}
      {tab === "rsa" ? (
        <Panel className="space-y-4 p-4">
          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">RSA Mode / Attack</label>
              <select
                aria-label="RSA attack"
                value={rsaAttack}
                onChange={(e) => setRsaAttack(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
              >
                <option value="inspect_or_decrypt">Inspect / Decrypt (given p, q or d)</option>
                <option value="small_e_root">Small-e Root (m^e &lt; n)</option>
                <option value="fermat">Fermat Factorization (close p, q)</option>
                <option value="trial_division">Trial Division &amp; Pollard rho</option>
                <option value="wiener">Wiener Continued Fraction (small d)</option>
                <option value="common_modulus">Common Modulus (coprime e1, e2)</option>
                <option value="hastad_broadcast">Håstad CRT Broadcast</option>
              </select>
            </div>
            <Button
              variant="primary"
              disabled={busy}
              onClick={() =>
                void runScopedSolver("rsa", async (ctx) => {
                  const broadcast_pairs =
                    rsaAttack === "hastad_broadcast"
                      ? (JSON.parse(rsaBroadcastJson) as Array<{ n: string; c: string }>)
                      : [];
                  const res = await api.cryptoRsa({
                    attack: rsaAttack,
                    n: rsaN || null,
                    e: rsaE || "65537",
                    c: rsaC || null,
                    p: rsaP || null,
                    q: rsaQ || null,
                    d: rsaD || null,
                    m: rsaM || null,
                    e2: rsaE2 || null,
                    c2: rsaC2 || null,
                    broadcast_pairs,
                    challenge_id: ctx.origin.challengeId,
                  });
                  if (!ctx.isCurrent()) return;
                  setRsaState({ origin: ctx.origin, data: res });
                })
              }
            >
              <Cpu className="h-3.5 w-3.5" />
              Run RSA Toolkit
            </Button>
          </div>

          {rsaAttack === "hastad_broadcast" ? (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
              <Input value={rsaE} onChange={(e) => setRsaE(e.target.value)} placeholder="Public exponent e (e.g., 3)" />
              <textarea
                rows={4}
                value={rsaBroadcastJson}
                onChange={(e) => setRsaBroadcastJson(e.target.value)}
                className="md:col-span-3 rounded-md border border-slate-800 bg-[#06090E] p-2 font-mono text-xs text-slate-100"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
              <Input value={rsaN} onChange={(e) => setRsaN(e.target.value)} placeholder="Modulus n (dec or 0x...)" />
              <Input value={rsaE} onChange={(e) => setRsaE(e.target.value)} placeholder="Public exponent e" />
              <Input value={rsaC} onChange={(e) => setRsaC(e.target.value)} placeholder="Ciphertext c (optional)" />
              {rsaAttack === "inspect_or_decrypt" ? (
                <>
                  <Input value={rsaP} onChange={(e) => setRsaP(e.target.value)} placeholder="p (optional)" />
                  <Input value={rsaQ} onChange={(e) => setRsaQ(e.target.value)} placeholder="q (optional)" />
                  <Input value={rsaD} onChange={(e) => setRsaD(e.target.value)} placeholder="d (optional)" />
                  <Input value={rsaM} onChange={(e) => setRsaM(e.target.value)} placeholder="m to encrypt (optional)" />
                </>
              ) : null}
              {rsaAttack === "common_modulus" ? (
                <>
                  <Input value={rsaE2} onChange={(e) => setRsaE2(e.target.value)} placeholder="e2" />
                  <Input value={rsaC2} onChange={(e) => setRsaC2(e.target.value)} placeholder="c2" />
                </>
              ) : null}
            </div>
          )}

          {rsaResult && activeRsa ? (
            <RaisedPanel className="space-y-2 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={rsaResult.succeeded ? "success" : "warn"}>
                    {rsaResult.succeeded ? "Attack / Computation Succeeded" : "No Recovery"}
                  </Badge>
                  <Badge tone="cyan">{rsaResult.attack}</Badge>
                </div>
                {(() => {
                  const rsaMatchedFlags = rsaResult.matched_flags ?? [];
                  const rsaFlagCand = extractPlausibleFlagCandidate(rsaResult.m_utf8, {
                    matchedFlags: rsaMatchedFlags,
                  });
                  const rsaReuseVal =
                    rsaResult.m_utf8 && rsaResult.m_utf8.trim()
                      ? rsaResult.m_utf8
                      : (rsaResult.m_hex ? rsaResult.m_hex : null);
                  const rsaSummaryLines = [
                    `Attack mode: \`${rsaResult.attack}\` (succeeded=${String(rsaResult.succeeded)})`,
                    ...(rsaResult.p ? [`Factored p: \`${rsaResult.p}\``] : []),
                    ...(rsaResult.q ? [`Factored q: \`${rsaResult.q}\``] : []),
                    ...(rsaResult.d ? [`Private exponent d: \`${rsaResult.d}\``] : []),
                    ...(rsaResult.m_hex ? [`Plaintext hex: \`${rsaResult.m_hex}\``] : []),
                    ...rsaResult.derivation_steps,
                  ];
                  return (
                    <CryptoResultActions
                      actionPrefix="rsa:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activeRsa.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onUseAsInput={
                        rsaReuseVal
                          ? () =>
                              applyResultAsInput(
                                activeRsa.origin,
                                rsaReuseVal,
                                `RSA (${rsaResult.attack}) output`,
                              )
                          : undefined
                      }
                      onSaveFlagCandidate={
                        rsaFlagCand
                          ? () =>
                              saveFlagFromResult(activeRsa.origin, "rsa:main", rsaFlagCand, {
                                matchedFlags: rsaMatchedFlags,
                              })
                          : undefined
                      }
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeRsa.origin,
                          actionPrefix: "rsa:main",
                          title: `RSA Attack (${rsaResult.attack})`,
                          content: [
                            ...rsaSummaryLines,
                            ...(rsaResult.m_utf8 ? [`\nRecovered UTF-8:\n${rsaResult.m_utf8}`] : []),
                          ].join("\n"),
                          confidence: rsaResult.succeeded ? "confirmed" : "info",
                          matchedFlags: rsaMatchedFlags,
                          evidence: {
                            attack: rsaResult.attack,
                            succeeded: rsaResult.succeeded,
                            factored: rsaResult.factored ?? null,
                            p: rsaResult.p ?? null,
                            q: rsaResult.q ?? null,
                            d: rsaResult.d ?? null,
                            m_hex: rsaResult.m_hex ?? null,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeRsa.origin,
                          actionPrefix: "rsa:main",
                          title: `RSA Cryptanalysis (${rsaResult.attack})`,
                          summaryLines: rsaSummaryLines,
                          outputText: rsaResult.m_utf8 ?? rsaResult.m_hex ?? null,
                          matchedFlags: rsaMatchedFlags,
                        })
                      }
                    />
                  );
                })()}
              </div>
              {rsaResult.m_utf8 || rsaResult.p || rsaResult.q || rsaResult.d ? (
                <div className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                  {rsaResult.m_utf8 ? (
                    <div className="text-emerald-300">Recovered UTF-8: {rsaResult.m_utf8}</div>
                  ) : null}
                  {rsaResult.m_hex ? (
                    <div className="text-slate-400">Hex: {rsaResult.m_hex}</div>
                  ) : null}
                  {rsaResult.p ? <div className="text-slate-400">p: {rsaResult.p}</div> : null}
                  {rsaResult.q ? <div className="text-slate-400">q: {rsaResult.q}</div> : null}
                  {rsaResult.d ? <div className="text-slate-400">d: {rsaResult.d}</div> : null}
                </div>
              ) : null}
              <ul className="list-inside list-disc space-y-0.5 text-[11px] text-slate-300">
                {rsaResult.derivation_steps.map((s, idx) => (
                  <li key={idx}>{s}</li>
                ))}
              </ul>
              <p className="text-[11px] text-slate-400">{rsaResult.explanation}</p>
              <p className="text-[11px] text-amber-300/80">Limitation: {rsaResult.limitations}</p>
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 7: Controlled Local Padding Oracle Simulator */}
      {tab === "padding_oracle" ? (
        <Panel className="space-y-4 p-4">
          <div className="flex items-start gap-2 rounded-md border border-cyan-500/30 bg-cyan-500/10 p-3 text-xs text-cyan-200">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
            <div>
              <div className="font-semibold">Controlled Local CBC Padding Oracle Simulator</div>
              <p className="mt-0.5 text-[11px] opacity-90">
                Runs strictly against an isolated in-memory AES-CBC oracle (max 8 blocks / 128 bytes). Never makes network calls.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            <Input
              value={poPlaintext}
              onChange={(e) => setPoPlaintext(e.target.value)}
              placeholder="Plaintext to encrypt & attack locally"
            />
            <select
              aria-label="Simulator plaintext format"
              value={poInputFmt}
              onChange={(e) => setPoInputFmt(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="utf8">Plaintext (UTF-8)</option>
              <option value="hex">Plaintext (Hex)</option>
            </select>
            <Input
              value={poKeyHex}
              onChange={(e) => setPoKeyHex(e.target.value)}
              placeholder="Optional AES Key Hex (auto-generated if blank)"
            />
            <Input
              value={poIvHex}
              onChange={(e) => setPoIvHex(e.target.value)}
              placeholder="Optional 16-byte IV Hex (auto-generated if blank)"
            />
            <Input
              value={poCtHex}
              onChange={(e) => setPoCtHex(e.target.value)}
              placeholder="Optional Ciphertext Hex (if attacking provided key+IV+CT)"
              className="md:col-span-2"
            />
          </div>

          <Button
            variant="primary"
            disabled={busy}
            onClick={() =>
              void runScopedSolver("padding_oracle", async (ctx) => {
                const res = await api.cryptoPaddingOracle({
                  plaintext: poCtHex.trim() ? null : poPlaintext,
                  input_format: poInputFmt,
                  ciphertext_hex: poCtHex.trim() || null,
                  iv_hex: poIvHex.trim() || null,
                  key_hex: poKeyHex.trim() || null,
                  challenge_id: ctx.origin.challengeId,
                });
                if (!ctx.isCurrent()) return;
                setPoState({ origin: ctx.origin, data: res });
              })
            }
          >
            Simulate Local Byte-by-Byte Recovery
          </Button>

          {poResult && activePo ? (
            <RaisedPanel className="space-y-2 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-2">
                  <Badge tone="success">Offline Simulator Only</Badge>
                  <Badge tone="cyan">Blocks: {poResult.block_count}</Badge>
                  <Badge tone="neutral">Oracle Queries: {poResult.total_oracle_queries}</Badge>
                  <Badge tone="neutral">PKCS#7 Pad Len: {poResult.pkcs7_pad_len}</Badge>
                </div>
                {(() => {
                  const poMatchedFlags = poResult.matched_flags ?? [];
                  const poFlagCand = extractPlausibleFlagCandidate(
                    poResult.recovered_plaintext_utf8,
                    {
                      excludeLiteral: "CTFForge_Padding_Oracle_Sim",
                      matchedFlags: poMatchedFlags,
                    },
                  );
                  const poSummary = [
                    `Simulator blocks: ${poResult.block_count} (${poResult.total_oracle_queries} oracle queries, PKCS#7 pad=${poResult.pkcs7_pad_len})`,
                    `IV hex: \`${poResult.iv_hex}\``,
                    `Recovered hex: \`${poResult.recovered_plaintext_hex}\``,
                  ];
                  return (
                    <CryptoResultActions
                      actionPrefix="po:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activePo.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onUseAsInput={
                        poResult.recovered_plaintext_utf8
                          ? () =>
                              applyResultAsInput(
                                activePo.origin,
                                poResult.recovered_plaintext_utf8,
                                "Padding Oracle recovered plaintext",
                              )
                          : undefined
                      }
                      onSaveFlagCandidate={
                        poFlagCand
                          ? () =>
                              saveFlagFromResult(activePo.origin, "po:main", poFlagCand, {
                                excludeLiteral: "CTFForge_Padding_Oracle_Sim",
                                matchedFlags: poMatchedFlags,
                              })
                          : undefined
                      }
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activePo.origin,
                          actionPrefix: "po:main",
                          title: `CBC Padding Oracle Simulation (${poResult.block_count} blocks, ${poResult.total_oracle_queries} queries)`,
                          content: `${poSummary.join("\n")}\n\nRecovered Plaintext:\n${poResult.recovered_plaintext_utf8}`,
                          confidence: "info",
                          matchedFlags: poMatchedFlags,
                          evidence: {
                            simulator_only: poResult.simulator_only,
                            block_count: poResult.block_count,
                            total_oracle_queries: poResult.total_oracle_queries,
                            pkcs7_pad_len: poResult.pkcs7_pad_len,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activePo.origin,
                          actionPrefix: "po:main",
                          title: `CBC Padding Oracle Recovery (${poResult.block_count} blocks)`,
                          summaryLines: poSummary,
                          outputText: poResult.recovered_plaintext_utf8,
                          matchedFlags: poMatchedFlags,
                        })
                      }
                    />
                  );
                })()}
              </div>
              <div className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                <div className="text-emerald-300">Recovered Plaintext: {poResult.recovered_plaintext_utf8}</div>
                <div className="text-slate-400">IV: {poResult.iv_hex}</div>
              </div>
              {poResult.blocks.map((blk) => (
                <div
                  key={blk.block_index}
                  className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]"
                >
                  <div className="text-cyan-300">
                    Block #{blk.block_index} ({blk.oracle_queries_used} queries): "{blk.recovered_ascii}"
                  </div>
                  <div className="text-slate-500">D_K(C_i): {blk.intermediate_state_hex}</div>
                </div>
              ))}
              <p className="text-[11px] text-amber-300/80">{poResult.limitations}</p>
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}

      {/* TAB 8: Hash ID & Digests */}
      {tab === "hash" ? (
        <Panel className="space-y-4 p-4">
          <div className="flex items-center gap-2">
            <select
              aria-label="Hash tool mode"
              value={hashMode}
              onChange={(e) => setHashMode(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="both">Identify Format &amp; Compute Digests</option>
              <option value="identify">Identify Hash Format Only</option>
              <option value="compute">Compute Local Digests Only</option>
            </select>
            <Button
              variant="primary"
              disabled={busy || !sharedInput.trim()}
              onClick={() =>
                void runScopedSolver("hash", async (ctx) => {
                  const res = await api.cryptoHash({ text: sharedInput, mode: hashMode });
                  if (!ctx.isCurrent()) return;
                  setHashState({ origin: ctx.origin, data: res });
                })
              }
            >
              <Hash className="h-3.5 w-3.5" />
              Analyze Hash / Input
            </Button>
          </div>

          {hashResult && activeHash ? (
            <RaisedPanel className="space-y-3 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-slate-400">
                  Mode: {hashResult.mode} · Input length: {hashResult.input_length} chars
                </span>
                {(() => {
                  const idSummary = hashResult.identified.map(
                    (m) =>
                      `${m.algorithm} [${m.confidence}] (hashcat=${m.hashcat_mode ?? "N/A"}, john=${m.john_format ?? "N/A"})`,
                  );
                  const digestLines = Object.entries(hashResult.digests).map(
                    ([alg, dig]) => `${alg.toUpperCase()}: ${dig}`,
                  );
                  return (
                    <CryptoResultActions
                      actionPrefix="hash:main"
                      canSaveToChallenge={canSaveCryptoResult(
                        activeHash.origin,
                        selectedChallengeId,
                        selectedFileId,
                      )}
                      activeActionKey={activeActionKey}
                      onSaveFinding={() =>
                        saveFindingFromResult({
                          origin: activeHash.origin,
                          actionPrefix: "hash:main",
                          title: `Hash Classification & Digests (${
                            hashResult.identified[0]?.algorithm ?? hashResult.mode
                          })`,
                          content: [
                            `Mode: ${hashResult.mode} (input length=${hashResult.input_length})`,
                            ...(idSummary.length > 0
                              ? [`Identified Formats:\n- ${idSummary.join("\n- ")}`]
                              : []),
                            ...(digestLines.length > 0
                              ? [`\nComputed Digests:\n${digestLines.join("\n")}`]
                              : []),
                          ].join("\n"),
                          confidence: "info",
                          evidence: {
                            mode: hashResult.mode,
                            identified: hashResult.identified,
                            digests: hashResult.digests,
                          },
                        })
                      }
                      onSaveNote={() =>
                        saveNoteFromResult({
                          origin: activeHash.origin,
                          actionPrefix: "hash:main",
                          title: `Hash Analysis (${
                            hashResult.identified[0]?.algorithm ?? hashResult.mode
                          })`,
                          summaryLines: [
                            `Mode: \`${hashResult.mode}\` (${hashResult.input_length} chars)`,
                            ...idSummary,
                          ],
                          outputText: digestLines.length > 0 ? digestLines.join("\n") : null,
                        })
                      }
                    />
                  );
                })()}
              </div>

              {hashResult.identified.length > 0 ? (
                <div className="space-y-1.5">
                  <div className="font-semibold text-slate-200">Identified Hash Formats</div>
                  {hashResult.identified.map((m, idx) => (
                    <div key={idx} className="rounded border border-slate-800 bg-[#06090E] p-2">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-cyan-300">{m.algorithm}</span>
                        <Badge tone={m.confidence === "high" ? "success" : "warn"}>
                          {m.confidence}
                        </Badge>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        Hashcat: {m.hashcat_mode ?? "N/A"} | John: {m.john_format ?? "N/A"} — {m.notes}
                      </div>
                    </div>
                  ))}
                </div>
              ) : null}

              {Object.keys(hashResult.digests).length > 0 ? (
                <div className="space-y-1">
                  <div className="font-semibold text-slate-200">Computed Digests (UTF-8 Input)</div>
                  <div className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                    {Object.entries(hashResult.digests).map(([alg, digest]) => (
                      <div
                        key={alg}
                        className="flex flex-wrap items-center justify-between gap-2 py-0.5"
                      >
                        <span className="uppercase text-cyan-400">{alg}</span>
                        <div className="flex items-center gap-2">
                          <span className="break-all text-slate-200">{digest}</span>
                          <CryptoResultActions
                            actionPrefix={`hash:digest:${alg}`}
                            canSaveToChallenge={false}
                            activeActionKey={activeActionKey}
                            onUseAsInput={() =>
                              applyResultAsInput(
                                activeHash.origin,
                                digest,
                                `${alg.toUpperCase()} digest`,
                              )
                            }
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
              <p className="text-[11px] text-amber-300/80">{hashResult.limitations}</p>
            </RaisedPanel>
          ) : null}
        </Panel>
      ) : null}
    </div>
  );
}
