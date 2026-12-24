import type { FindingItem, MaskedFlag, NoteItem } from "../../types/api";
import {
  CryptoActionGuard,
  CryptoLabAsyncTracker,
  canSaveCryptoResult,
  coerceClassicalMode,
  coerceSymmetricOperation,
  createDefaultCryptoChallengeInputs,
  createEmptyCryptoResultSlots,
  executeCryptoSaveFinding,
  executeCryptoSaveFlagCandidate,
  executeCryptoSaveNote,
  executeCryptoUseAsInput,
  extractPlausibleFlagCandidate,
  getAllowedClassicalModes,
  getAllowedSymmetricOperations,
  resetCryptoLabSession,
  unwrapScopedCryptoResult,
  type ScopedCryptoResult,
} from "./cryptoLabState";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function makeStubFinding(id: string, challengeId: string, fileId: string | null): FindingItem {
  return {
    id,
    challenge_id: challengeId,
    file_id: fileId,
    job_id: null,
    title: "Saved Crypto Finding",
    category: "crypto",
    severity: "info",
    confidence: "hypothesis",
    content: "Scrubbed content",
    evidence_json: { solver: "classical" },
    created_at: "2026-11-28T00:00:00Z",
    updated_at: "2026-11-28T00:00:00Z",
  };
}

function makeStubNote(id: string, challengeId: string): NoteItem {
  return {
    id,
    challenge_id: challengeId,
    title: "Saved Crypto Note",
    content_markdown: "## Saved Crypto Note",
    pinned: false,
    created_at: "2026-11-28T00:00:00Z",
    updated_at: "2026-11-28T00:00:00Z",
  };
}

function makeStubMaskedFlag(id: string, challengeId: string, refId: string | null): MaskedFlag {
  return {
    id,
    challenge_id: challengeId,
    value_masked: "CTF{ab****************yz}",
    status: "candidate",
    source_type: "lab",
    source_ref_id: refId,
    confirmed_at: null,
    created_at: "2026-11-28T00:00:00Z",
  };
}

export function runCryptoLabGroupATests(): number {
  let passed = 0;

  // 1: Challenge-switch & file-switch result isolation
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-A", "file-A1");

    const reqA = tracker.beginSolverRequest("autosolve", "ch-A", "file-A1", "cipher_a1.txt");
    const scopedA: ScopedCryptoResult<{ output: string }> = {
      origin: reqA.origin,
      data: { output: "Challenge A decoded" },
    };

    assertEqual(
      unwrapScopedCryptoResult(scopedA, "ch-B", "file-B1"),
      null,
      "Challenge A result hidden on Challenge B",
    );
    assertEqual(
      unwrapScopedCryptoResult(scopedA, "ch-A", "file-A2"),
      null,
      "File A1 result hidden on File A2",
    );
    assertEqual(
      unwrapScopedCryptoResult(scopedA, "", ""),
      null,
      "Challenge A result hidden in Standalone mode",
    );
  }
  passed += 1;

  // 2: Ordinary tab switching within the same (challengeId, fileId) preserves valid results
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-A", "file-A1");

    const autoReq = tracker.beginSolverRequest("autosolve", "ch-A", "file-A1", "cipher.bin");
    const xorReq = tracker.beginSolverRequest("xor", "ch-A", "file-A1", "cipher.bin");
    const rsaReq = tracker.beginSolverRequest("rsa", "ch-A", "file-A1", "cipher.bin");

    const autoScoped: ScopedCryptoResult<string> = { origin: autoReq.origin, data: "auto-ok" };
    const xorScoped: ScopedCryptoResult<string> = { origin: xorReq.origin, data: "xor-ok" };
    const rsaScoped: ScopedCryptoResult<string> = { origin: rsaReq.origin, data: "rsa-ok" };

    // Simulate switching across tabs without changing selectedChallengeId or selectedFileId
    const syncNoOp = tracker.syncSelection("ch-A", "file-A1");
    assertEqual(syncNoOp.selectionChanged, false, "tab switch does not trigger selection reset");
    assertEqual(syncNoOp.challengeChanged, false, "tab switch does not trigger challenge reset");
    assert(
      unwrapScopedCryptoResult(autoScoped, "ch-A", "file-A1") === autoScoped &&
        unwrapScopedCryptoResult(xorScoped, "ch-A", "file-A1") === xorScoped &&
        unwrapScopedCryptoResult(rsaScoped, "ch-A", "file-A1") === rsaScoped,
      "all solver slots remain visible across ordinary tab switches on same challenge/file",
    );
    assertEqual(
      canSaveCryptoResult(xorScoped.origin, "ch-A", "file-A1"),
      true,
      "saving remains enabled after tab switches on same challenge/file",
    );
  }
  passed += 1;

  // 3: Stale AutoSolve and stale Classical responses cannot overwrite current state
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-A", "file-A1");

    const staleAuto = tracker.beginSolverRequest("autosolve", "ch-A", "file-A1", "a1.bin");
    const staleClassical = tracker.beginSolverRequest("classical", "ch-A", "file-A1", "a1.bin");
    assert(staleAuto.isCurrent() && staleClassical.isCurrent(), "initial requests active");

    const switchInfo = tracker.syncSelection("ch-B", "file-B1");
    assertEqual(switchInfo.selectionChanged, true, "selectionChanged true");
    assertEqual(switchInfo.challengeChanged, true, "challengeChanged true");
    assertEqual(staleAuto.isCurrent(), false, "stale AutoSolve rejected after challenge switch");
    assertEqual(
      staleClassical.isCurrent(),
      false,
      "stale Classical rejected after challenge switch",
    );

    // File switch within ch-B also invalidates in-flight Classical/AutoSolve
    const fileSwitchAuto = tracker.beginSolverRequest("autosolve", "ch-B", "file-B1", "b1.bin");
    const fileSwitchInfo = tracker.syncSelection("ch-B", "file-B2");
    assertEqual(fileSwitchInfo.selectionChanged, true, "file switch selectionChanged true");
    assertEqual(fileSwitchInfo.challengeChanged, false, "file switch challengeChanged false");
    assertEqual(
      fileSwitchAuto.isCurrent(),
      false,
      "stale AutoSolve rejected after file switch within same challenge",
    );

    // Rapid second request on same slot supersedes older request while keeping other slot alive
    const classReq1 = tracker.beginSolverRequest("classical", "ch-B", "file-B2", "b2.bin");
    const freqReq1 = tracker.beginSolverRequest("frequency", "ch-B", "file-B2", "b2.bin");
    const classReq2 = tracker.beginSolverRequest("classical", "ch-B", "file-B2", "b2.bin");
    assertEqual(classReq1.isCurrent(), false, "superseded classical request rejected");
    assertEqual(classReq2.isCurrent(), true, "newest classical request active");
    assertEqual(freqReq1.isCurrent(), true, "independent frequency slot preserved");
  }
  passed += 1;

  // 4: Stale result save rejection across challenge/file changes and standalone mode
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-A", "file-A1");
    const reqA = tracker.beginSolverRequest("xor", "ch-A", "file-A1", "a1.bin");

    const validSave = tracker.beginSaveForOrigin(reqA.origin, "ch-A", "file-A1");
    assert(validSave !== null, "save allowed when selection matches origin");
    assertEqual(validSave!.challengeId, "ch-A", "save uses originating challengeId");
    assertEqual(validSave!.fileId, "file-A1", "save uses originating fileId");

    tracker.syncSelection("ch-B", "file-B1");
    assertEqual(validSave!.isCurrent(), false, "in-flight save marked stale on switch");
    assertEqual(
      canSaveCryptoResult(reqA.origin, "ch-B", "file-B1"),
      false,
      "canSaveCryptoResult blocks Challenge A origin under Challenge B",
    );
    assertEqual(
      tracker.beginSaveForOrigin(reqA.origin, "ch-B", "file-B1"),
      null,
      "beginSaveForOrigin rejects Challenge A origin under Challenge B",
    );

    tracker.syncSelection("", "");
    const standaloneReq = tracker.beginSolverRequest("recipe", "", "", null);
    assertEqual(
      canSaveCryptoResult(standaloneReq.origin, "", ""),
      false,
      "standalone result cannot save without bound challenge",
    );
  }
  passed += 1;

  // 5: File list load race protection + StrictMode unmount/remount + guard reset
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-A", "");
    const filesA = tracker.beginFilesLoad("ch-A");
    tracker.syncSelection("ch-B", "");
    const filesB = tracker.beginFilesLoad("ch-B");
    assertEqual(filesA.isCurrent(), false, "stale ch-A listFiles rejected");
    assertEqual(filesB.isCurrent(), true, "active ch-B listFiles valid");

    tracker.unmount();
    assertEqual(filesB.isCurrent(), false, "unmount invalidates in-flight listFiles");
    tracker.mount();
    const filesB2 = tracker.beginFilesLoad("ch-B");
    assertEqual(filesB2.isCurrent(), true, "StrictMode remount works cleanly");

    const guard = new CryptoActionGuard();
    const lock1 = guard.tryAcquire("finding:xor");
    assert(lock1 !== null && guard.isBusy("finding:xor"), "acquired action key");
    guard.reset();
    assertEqual(guard.hasAnyBusy(), false, "guard reset clears busy keys");
    assertEqual(lock1!.ownsLock(), false, "old lock invalidated after reset");
  }
  passed += 1;

  return passed;
}

export async function runCryptoLabGroupBTests(): Promise<number> {
  let passed = 0;

  // 6: Plausible flag candidate extraction rules (no fabricated candidates from binary/demo/empty)
  {
    assertEqual(
      extractPlausibleFlagCandidate("  CTF{synthetic_unit_candidate_01}  "),
      "CTF{synthetic_unit_candidate_01}",
      "valid printable candidate trimmed and accepted",
    );
    assertEqual(extractPlausibleFlagCandidate(""), null, "empty string rejected");
    assertEqual(extractPlausibleFlagCandidate("ab"), null, "too-short (<3) string rejected");
    assertEqual(extractPlausibleFlagCandidate("A".repeat(513)), null, "oversized (>512) rejected");
    assertEqual(
      extractPlausibleFlagCandidate("bad\u0000null"),
      null,
      "NUL-byte string rejected",
    );
    assertEqual(
      extractPlausibleFlagCandidate("bad\u0007bell"),
      null,
      "control-char string rejected",
    );
    assertEqual(
      extractPlausibleFlagCandidate("\ufffd\ufffd\ufffd\ufffdX"),
      null,
      "replacement-char binary noise rejected",
    );
    assertEqual(
      extractPlausibleFlagCandidate("CTFForge_Padding_Oracle_Sim", {
        excludeLiteral: "CTFForge_Padding_Oracle_Sim",
      }),
      null,
      "untouched Padding Oracle demo string excluded from Flag Candidate",
    );
  }
  passed += 1;

  // 7: Correct Finding attribution, client-known flag redaction, and stale-origin save rejection
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-101", "file-202");
    const req = tracker.beginSolverRequest("classical", "ch-101", "file-202", "rot13_msg.txt");

    let capturedCid = null as string | null;
    let capturedPayload = null as Record<string, unknown> | null;
    let lastNotice = null as string | null;
    let lastError = null as string | null;
    const syntheticTok = "CTF{synthetic_client_match_7001}";

    const outcome = await executeCryptoSaveFinding({
      origin: req.origin,
      currentChallengeId: "ch-101",
      currentFileId: "file-202",
      actionKey: "classical:main:finding",
      title: `Decoded ${syntheticTok}`,
      content: `Plaintext output: ${syntheticTok}`,
      confidence: "confirmed",
      matchedFlags: [syntheticTok],
      evidence: { cipher: "caesar", shift: 13 },
      tracker,
      guard,
      deps: {
        createFinding: async (cid, payload) => {
          capturedCid = cid;
          capturedPayload = payload as unknown as Record<string, unknown>;
          return makeStubFinding("fd-1", cid, payload.file_id ?? null);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: (m) => {
          lastNotice = m;
        },
        onError: (m) => {
          lastError = m;
        },
      },
    });

    assertEqual(outcome.status, "saved", "Finding save succeeded");
    assertEqual(capturedCid, "ch-101", "Finding attributed to originating challengeId");
    assert(capturedPayload !== null, "Finding payload captured");
    assertEqual(capturedPayload!["file_id"], "file-202", "Finding attributed to originating fileId");
    assertEqual(capturedPayload!["category"], "crypto", "Finding category set to crypto");
    assertEqual(capturedPayload!["confidence"], "confirmed", "Finding confidence preserved");
    assert(
      !String(capturedPayload!["title"]).includes(syntheticTok) &&
        !String(capturedPayload!["content"]).includes(syntheticTok),
      "client-known matchedFlags redacted prior to Finding request",
    );
    const ev = capturedPayload!["evidence_json"] as Record<string, unknown>;
    assertEqual(ev["solver"], "classical", "evidence_json records solver slot");
    assertEqual(
      ev["source_filename"],
      "rot13_msg.txt",
      "evidence_json records originating filename",
    );
    assertEqual(ev["cipher"], "caesar", "evidence_json merges solver metadata");
    assert(
      lastNotice !== null && lastNotice.includes("rot13_msg.txt"),
      "Finding notice confirms artifact attribution",
    );
    assertEqual(lastError, null, "no error on valid Finding save");

    // Attempt to save Challenge 101 result after switching UI selection to Challenge 999
    tracker.syncSelection("ch-999", "file-999");
    let crossCallCount = 0;
    const crossOutcome = await executeCryptoSaveFinding({
      origin: req.origin,
      currentChallengeId: "ch-999",
      currentFileId: "file-999",
      actionKey: "classical:main:finding",
      title: "Cross-challenge stale finding",
      content: "Should never send",
      tracker,
      guard,
      deps: {
        createFinding: async () => {
          crossCallCount += 1;
          return makeStubFinding("fd-x", "ch-999", "file-999");
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: () => undefined,
        onError: (m) => {
          lastError = m;
        },
      },
    });
    assertEqual(crossOutcome.status, "rejected_origin", "cross-challenge Finding save rejected");
    assertEqual(crossCallCount, 0, "zero API calls made on rejected cross-challenge Finding save");
    assert(lastError !== null, "user-visible error surfaced on stale save attempt");
  }
  passed += 1;

  // 8: Correct Note attribution, Markdown formatting, and stale-origin save rejection
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-301", "file-401");
    const req = tracker.beginSolverRequest("rsa", "ch-301", "file-401", "pubkey.pem");

    let capturedCid = null as string | null;
    let capturedMd = "";
    let capturedTitle = "";

    const outcome = await executeCryptoSaveNote({
      origin: req.origin,
      currentChallengeId: "ch-301",
      currentFileId: "file-401",
      actionKey: "rsa:main:note",
      title: "RSA Cryptanalysis (wiener)",
      summaryLines: ["Factored p: `10007`", "Factored q: `10009`"],
      outputText: "Recovered message preview",
      tracker,
      guard,
      deps: {
        createNote: async (cid, payload) => {
          capturedCid = cid;
          capturedTitle = payload.title;
          capturedMd = payload.content_markdown;
          return makeStubNote("note-1", cid);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: () => undefined,
        onError: () => undefined,
      },
    });

    assertEqual(outcome.status, "saved", "Note save succeeded");
    assertEqual(capturedCid, "ch-301", "Note attributed to originating challengeId");
    assertEqual(capturedTitle, "RSA Cryptanalysis (wiener)", "Note title preserved");
    assert(capturedMd.includes("## RSA Cryptanalysis (wiener)"), "Markdown heading preserved");
    assert(capturedMd.includes("- **Solver Module:** `rsa`"), "Solver module attributed");
    assert(
      capturedMd.includes("`pubkey.pem` (`file-401`)"),
      "Source artifact filename and fileId preserved in Note Markdown",
    );
    assert(
      capturedMd.includes("```text\nRecovered message preview\n```"),
      "Fenced output block preserved in Note Markdown",
    );

    // Switching file within same challenge rejects stale Note callback
    tracker.syncSelection("ch-301", "file-402");
    let staleNoteCalls = 0;
    const rejectedNote = await executeCryptoSaveNote({
      origin: req.origin,
      currentChallengeId: "ch-301",
      currentFileId: "file-402",
      actionKey: "rsa:main:note",
      title: "Stale file note",
      summaryLines: ["stale"],
      tracker,
      guard,
      deps: {
        createNote: async () => {
          staleNoteCalls += 1;
          return makeStubNote("note-x", "ch-301");
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: () => undefined,
        onError: () => undefined,
      },
    });
    assertEqual(rejectedNote.status, "rejected_origin", "file-switched Note save rejected");
    assertEqual(staleNoteCalls, 0, "zero API calls on rejected file-switched Note save");
  }
  passed += 1;

  // 9: Encrypted Flag Candidate vault integration, masked-only UI notice, & invalid candidate rejection
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-501", "file-601");
    const req = tracker.beginSolverRequest("xor", "ch-501", "file-601", "otp_dump.bin");

    const syntheticCandidate = "CTF{synthetic_vault_candidate_7788}";
    let capturedCid = null as string | null;
    let capturedFlagPayload = null as Record<string, unknown> | null;
    let vaultNotice = "";

    const validVault = await executeCryptoSaveFlagCandidate({
      origin: req.origin,
      currentChallengeId: "ch-501",
      currentFileId: "file-601",
      actionKey: "xor:cand:0:flag",
      candidateValue: syntheticCandidate,
      tracker,
      guard,
      deps: {
        createFlag: async (cid, payload) => {
          capturedCid = cid;
          capturedFlagPayload = payload as unknown as Record<string, unknown>;
          return makeStubMaskedFlag("flag-1", cid, payload.source_ref_id ?? null);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: (m) => {
          vaultNotice = m;
        },
        onError: () => undefined,
      },
    });

    assertEqual(validVault.status, "saved", "Flag Candidate vaulting succeeded");
    assertEqual(capturedCid, "ch-501", "Flag Candidate vaulted under originating challengeId");
    assert(capturedFlagPayload !== null, "Flag Candidate payload captured");
    assertEqual(capturedFlagPayload!["status"], "candidate", "Flag vaulted with candidate status");
    assertEqual(
      capturedFlagPayload!["mark_challenge_solved"],
      false,
      "Candidate flag does not prematurely mark challenge solved",
    );
    assertEqual(capturedFlagPayload!["source_type"], "lab", "source_type set to lab");
    assertEqual(
      capturedFlagPayload!["source_ref_id"],
      "file-601",
      "source_ref_id records originating fileId",
    );
    assert(
      vaultNotice.includes("CTF{ab****************yz}") &&
        !vaultNotice.includes(syntheticCandidate),
      "UI notice displays masked value only and never leaks raw candidate plaintext",
    );

    // Unprintable/empty output must not call Flag Vault API
    let invalidCalls = 0;
    const invalidVault = await executeCryptoSaveFlagCandidate({
      origin: req.origin,
      currentChallengeId: "ch-501",
      currentFileId: "file-601",
      actionKey: "xor:cand:1:flag",
      candidateValue: "\u0000\u0001",
      tracker,
      guard,
      deps: {
        createFlag: async () => {
          invalidCalls += 1;
          return makeStubMaskedFlag("flag-x", "ch-501", null);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: () => undefined,
        onError: () => undefined,
      },
    });
    assertEqual(invalidVault.status, "invalid_input", "binary noise rejected before vault call");
    assertEqual(invalidCalls, 0, "zero vault calls on non-plausible candidate");
  }
  passed += 1;

  // 10: Use as Input transfers output, preserves challenge/file, switches hidden-input tabs, & blocks cross-challenge reuse
  {
    const tracker = new CryptoLabAsyncTracker();
    tracker.mount();
    tracker.syncSelection("ch-701", "file-801");
    const rsaReq = tracker.beginSolverRequest("rsa", "ch-701", "file-801", "params.txt");

    let activeChallenge = "ch-701";
    let activeFile = "file-801";
    let bufferText = "previous_input";
    let bufferOrigin = null as { challengeId: string | null; fileId: string | null } | null;
    let activeTab = "rsa";
    let lastNotice = "";
    let lastErr = "";

    const okRsaTransfer = executeCryptoUseAsInput({
      origin: rsaReq.origin,
      currentChallengeId: activeChallenge,
      currentFileId: activeFile,
      currentTab: activeTab,
      tabsHidingInput: ["rsa", "padding_oracle"],
      fallbackInputTab: "recipe",
      value: "4354467b6e6578745f73746167657d",
      sourceLabel: "RSA (wiener) output",
      tracker,
      onSetInput: (val, orig) => {
        bufferText = val;
        bufferOrigin = orig;
      },
      onSelectTab: (nextTab) => {
        activeTab = nextTab;
      },
      onNotice: (m) => {
        lastNotice = m;
      },
      onError: (m) => {
        lastErr = m;
      },
    });

    assertEqual(okRsaTransfer, true, "Use as Input succeeded on matching selection");
    assertEqual(bufferText, "4354467b6e6578745f73746167657d", "Active Input Buffer updated");
    assertEqual(activeChallenge, "ch-701", "selectedChallengeId unchanged by Use as Input");
    assertEqual(activeFile, "file-801", "selectedFileId unchanged by Use as Input");
    assertEqual(activeTab, "recipe", "RSA tab switches to recipe so input buffer is visible");
    assert(
      bufferOrigin !== null &&
        bufferOrigin.challengeId === "ch-701" &&
        bufferOrigin.fileId === "file-801",
      "input buffer source attribution preserved",
    );
    assert(
      lastNotice.includes("RSA (wiener) output") && lastNotice.includes("params.txt"),
      "clear feedback shown about reused output and source artifact",
    );
    assertEqual(lastErr, "", "no error on valid Use as Input");

    // Text-buffer tab (e.g. classical) stays on classical tab
    activeTab = "classical";
    const classReq = tracker.beginSolverRequest("classical", "ch-701", "file-801", "params.txt");
    const okClassTransfer = executeCryptoUseAsInput({
      origin: classReq.origin,
      currentChallengeId: activeChallenge,
      currentFileId: activeFile,
      currentTab: activeTab,
      tabsHidingInput: ["rsa", "padding_oracle"],
      fallbackInputTab: "recipe",
      value: "stage2_payload",
      sourceLabel: "Classical caesar output",
      tracker,
      onSetInput: (val) => {
        bufferText = val;
      },
      onSelectTab: (nextTab) => {
        activeTab = nextTab;
      },
      onNotice: () => undefined,
      onError: () => undefined,
    });
    assertEqual(okClassTransfer, true, "Use as Input on classical succeeded");
    assertEqual(activeTab, "classical", "classical tab stays on classical");
    assertEqual(bufferText, "stage2_payload", "classical output loaded into buffer");

    // Cross-challenge stale origin reuse rejected
    activeChallenge = "ch-702";
    activeFile = "file-802";
    tracker.syncSelection(activeChallenge, activeFile);
    const crossTransfer = executeCryptoUseAsInput({
      origin: classReq.origin,
      currentChallengeId: activeChallenge,
      currentFileId: activeFile,
      currentTab: activeTab,
      value: "should_not_cross_boundary",
      sourceLabel: "Stale output",
      tracker,
      onSetInput: (val) => {
        bufferText = val;
      },
      onNotice: () => undefined,
      onError: (m) => {
        lastErr = m;
      },
    });
    assertEqual(crossTransfer, false, "cross-challenge Use as Input blocked");
    assertEqual(bufferText, "stage2_payload", "buffer not overwritten by cross-challenge stale data");
    assert(lastErr.length > 0, "error surfaced when attempting cross-challenge Use as Input");
  }
  passed += 1;

  // 11: Duplicate concurrent save clicks do not generate duplicate API requests
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-901", "file-901");
    const req = tracker.beginSolverRequest("recipe", "ch-901", "file-901", "chain.b64");

    let apiCallCount = 0;
    let resolveInFlight = null as ((val: FindingItem) => void) | null;
    const activeKeys: Array<string | null> = [];

    const firstClickPromise = executeCryptoSaveFinding({
      origin: req.origin,
      currentChallengeId: "ch-901",
      currentFileId: "file-901",
      actionKey: "recipe:final:finding",
      title: "Recipe Finding",
      content: "Decoded chain",
      tracker,
      guard,
      deps: {
        createFinding: (cid, payload) => {
          apiCallCount += 1;
          return new Promise<FindingItem>((resolve) => {
            resolveInFlight = resolve;
            void payload;
            void cid;
          });
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: (k) => activeKeys.push(k),
        onNotice: () => undefined,
        onError: () => undefined,
      },
    });

    const duplicateClickOutcome = await executeCryptoSaveFinding({
      origin: req.origin,
      currentChallengeId: "ch-901",
      currentFileId: "file-901",
      actionKey: "recipe:final:finding",
      title: "Recipe Finding",
      content: "Decoded chain",
      tracker,
      guard,
      deps: {
        createFinding: async (cid) => {
          apiCallCount += 1;
          return makeStubFinding("fd-dup", cid, "file-901");
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: (k) => activeKeys.push(k),
        onNotice: () => undefined,
        onError: () => undefined,
      },
    });

    assertEqual(duplicateClickOutcome.status, "duplicate_busy", "second concurrent click blocked");
    assertEqual(apiCallCount, 1, "backend API invoked only once");
    assert(resolveInFlight !== null, "in-flight resolver captured");
    resolveInFlight!(makeStubFinding("fd-ok", "ch-901", "file-901"));

    const firstOutcome = await firstClickPromise;
    assertEqual(firstOutcome.status, "saved", "initial save completed cleanly");
    assertEqual(activeKeys[0], "recipe:final:finding", "active key set on start");
    assertEqual(activeKeys[activeKeys.length - 1], null, "active key cleared on finish");
  }
  passed += 1;

  // 12: API failure preserves scoped result, surfaces error, releases lock, and allows immediate retry
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-950", "file-950");
    const req = tracker.beginSolverRequest("symmetric", "ch-950", "file-950", "aes.bin");
    const scopedSymResult: ScopedCryptoResult<{ output_utf8: string }> = {
      origin: req.origin,
      data: { output_utf8: "Recovered AES block plaintext" },
    };

    let attempts = 0;
    let surfacedError = null as string | null;
    let surfacedNotice = null as string | null;
    let currentBusyKey = null as string | null;

    const createFindingFlaky = async (cid: string): Promise<FindingItem> => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error("Transient 503 database busy");
      }
      return makeStubFinding("fd-retry-ok", cid, "file-950");
    };

    const firstTry = await executeCryptoSaveFinding({
      origin: scopedSymResult.origin,
      currentChallengeId: "ch-950",
      currentFileId: "file-950",
      actionKey: "sym:main:finding",
      title: "AES-CBC Decrypt",
      content: scopedSymResult.data.output_utf8,
      tracker,
      guard,
      deps: {
        createFinding: createFindingFlaky,
        extractErrorMessage: (err, fb) => (err instanceof Error ? err.message : fb),
      },
      ui: {
        onActiveKeyChange: (k) => {
          currentBusyKey = k;
        },
        onNotice: (m) => {
          surfacedNotice = m;
        },
        onError: (m) => {
          surfacedError = m;
        },
      },
    });

    assertEqual(firstTry.status, "failed", "first save reports failed status");
    assertEqual(surfacedError, "Transient 503 database busy", "API error message surfaced");
    assertEqual(currentBusyKey, null, "busy key cleared after error");
    assertEqual(guard.isBusy("sym:main:finding"), false, "action lock released after error");
    assert(
      unwrapScopedCryptoResult(scopedSymResult, "ch-950", "file-950") === scopedSymResult,
      "scoped solver result preserved after API error",
    );

    // Retry immediately after failure
    const retryTry = await executeCryptoSaveFinding({
      origin: scopedSymResult.origin,
      currentChallengeId: "ch-950",
      currentFileId: "file-950",
      actionKey: "sym:main:finding",
      title: "AES-CBC Decrypt",
      content: scopedSymResult.data.output_utf8,
      tracker,
      guard,
      deps: {
        createFinding: createFindingFlaky,
        extractErrorMessage: (err, fb) => (err instanceof Error ? err.message : fb),
      },
      ui: {
        onActiveKeyChange: (k) => {
          currentBusyKey = k;
        },
        onNotice: (m) => {
          surfacedNotice = m;
        },
        onError: (m) => {
          surfacedError = m;
        },
      },
    });

    assertEqual(retryTry.status, "saved", "retry after API error succeeded");
    assertEqual(attempts, 2, "second attempt executed");
    assert(surfacedNotice !== null && surfacedNotice.includes("aes.bin"), "retry notice shown");
  }
  passed += 1;

  return passed;
}

export async function runCryptoLabGroupCTests(): Promise<number> {
  let passed = 0;

  // 13 (QA-G-01): Cipher mode and symmetric operation helpers reject unsupported combinations
  {
    assertEqual(coerceClassicalMode("atbash", "bruteforce"), "transform", "Atbash coerces bruteforce");
    assertEqual(coerceClassicalMode("vigenere", "bruteforce"), "decrypt", "Vigenere coerces bruteforce");
    assertEqual(coerceClassicalMode("vigenere", "break"), "break", "Vigenere keeps valid break");
    assertEqual(
      getAllowedClassicalModes("morse").some((m) => m.id === "bruteforce"),
      false,
      "Morse omits bruteforce",
    );
    assertEqual(
      coerceSymmetricOperation("chacha20", "inspect_ecb"),
      "decrypt",
      "ChaCha20 coerces inspect_ecb",
    );
    assertEqual(
      getAllowedSymmetricOperations("chacha20").some((op) => op.id === "inspect_ecb"),
      false,
      "ChaCha20 omits inspect_ecb",
    );
  }
  passed += 1;

  // 14 (QA-G-04): Strict flag candidate extraction works past offset 512 and excludes surrounding prose
  {
    const longProsePrefix = "Natural English preamble repeated carefully. ".repeat(14);
    assert(longProsePrefix.length > 600, "preamble exceeds 600 chars");
    const exactToken = "CTF{r21_frontend_offset_620_ok}";
    const proseWithFlag = `${longProsePrefix} Secret flag is ${exactToken} with extra prose after.`;

    assertEqual(
      extractPlausibleFlagCandidate(proseWithFlag),
      exactToken,
      "extracts exact flag token past offset 512 without surrounding prose",
    );
    assertEqual(
      extractPlausibleFlagCandidate("Just normal English explanation with no flag format at all."),
      null,
      "rejects ordinary prose with no flag token",
    );
    assertEqual(
      extractPlausibleFlagCandidate(longProsePrefix + " CUSTOM-TOKEN-9988 trailer", {
        matchedFlags: ["CUSTOM-TOKEN-9988"],
      }),
      "CUSTOM-TOKEN-9988",
      "accepts server-validated custom regex flag token without prose",
    );
  }
  passed += 1;

  // 15 (QA-G-03): Truncated previews emit warnings on transfer, Finding save, and Note save
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-r21", "file-r21");
    const req = tracker.beginSolverRequest("xor", "ch-r21", "file-r21", "long_cipher.bin");

    let bufferVal = "";
    let transferNotice = "";
    const transferred = executeCryptoUseAsInput({
      origin: req.origin,
      currentChallengeId: "ch-r21",
      currentFileId: "file-r21",
      currentTab: "xor",
      value: "X".repeat(512),
      sourceLabel: "XOR Candidate",
      isTruncated: true,
      fullLength: 1600,
      tracker,
      onSetInput: (val) => {
        bufferVal = val;
      },
      onNotice: (m) => {
        transferNotice = m;
      },
      onError: () => undefined,
    });
    assertEqual(transferred, true, "truncated Use as Input succeeds with warning");
    assertEqual(bufferVal.length, 512, "truncated value transferred");
    assert(
      transferNotice.includes("WARNING:") && transferNotice.includes("512 of 1600"),
      "Use as Input surfaces explicit truncation warning and lengths",
    );

    let capturedFindingPayload = null as Record<string, unknown> | null;
    let findingNotice = "";
    await executeCryptoSaveFinding({
      origin: req.origin,
      currentChallengeId: "ch-r21",
      currentFileId: "file-r21",
      actionKey: "xor:cand:0:finding",
      title: "XOR Truncated Preview",
      content: "Decoded Preview:\n" + "X".repeat(512),
      isTruncated: true,
      fullLength: 1600,
      tracker,
      guard,
      deps: {
        createFinding: async (cid, payload) => {
          capturedFindingPayload = payload as unknown as Record<string, unknown>;
          return makeStubFinding("fd-r21", cid, payload.file_id ?? null);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: (m) => {
          findingNotice = m;
        },
        onError: () => undefined,
      },
    });
    assert(capturedFindingPayload !== null, "Finding payload captured");
    assert(
      String(capturedFindingPayload!["content"]).includes("Saved from truncated preview (1600 total chars)"),
      "Finding content includes explicit truncation warning",
    );
    const fdEv = capturedFindingPayload!["evidence_json"] as Record<string, unknown>;
    assertEqual(fdEv["output_truncated"], true, "Finding evidence_json records output_truncated=true");
    assertEqual(fdEv["full_output_length"], 1600, "Finding evidence_json records full_output_length");
    assert(findingNotice.includes("truncated preview"), "Finding notice flags truncation");

    let capturedNoteMd = "";
    let noteNotice = "";
    await executeCryptoSaveNote({
      origin: req.origin,
      currentChallengeId: "ch-r21",
      currentFileId: "file-r21",
      actionKey: "xor:cand:0:note",
      title: "XOR Truncated Note",
      summaryLines: ["XOR mode: single_byte_bruteforce"],
      outputText: "X".repeat(512),
      isTruncated: true,
      fullLength: 1600,
      tracker,
      guard,
      deps: {
        createNote: async (cid, payload) => {
          capturedNoteMd = payload.content_markdown;
          return makeStubNote("nt-r21", cid);
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      ui: {
        onActiveKeyChange: () => undefined,
        onNotice: (m) => {
          noteNotice = m;
        },
        onError: () => undefined,
      },
    });
    assert(
      capturedNoteMd.includes("Truncation Warning") && capturedNoteMd.includes("512 of 1600 chars"),
      "Note Markdown discloses truncation explicitly",
    );
    assert(noteNotice.includes("truncated preview"), "Note notice flags truncation");
  }
  passed += 1;

  // 16 (QA-G-06): Symmetric reset clears all 9 solver slots, errors, locks, & challenge-scoped inputs
  {
    const tracker = new CryptoLabAsyncTracker();
    const guard = new CryptoActionGuard();
    tracker.mount();
    tracker.syncSelection("ch-sym", "file-sym");

    const preResetReq = tracker.beginSolverRequest("classical", "ch-sym", "file-sym", "cipher.txt");
    const preResetSaveLock = guard.tryAcquire("classical:main:finding");
    assert(preResetReq.isCurrent() && preResetSaveLock !== null, "pre-reset state active");

    const { results, inputs } = resetCryptoLabSession(tracker, guard);
    const emptySlots = createEmptyCryptoResultSlots();
    const defaultInputs = createDefaultCryptoChallengeInputs();

    assertEqual(results.autosolve, emptySlots.autosolve, "autosolve slot cleared");
    assertEqual(results.recipe, emptySlots.recipe, "recipe slot cleared");
    assertEqual(results.classical, emptySlots.classical, "classical slot cleared");
    assertEqual(results.frequency, emptySlots.frequency, "frequency slot cleared");
    assertEqual(results.xor, emptySlots.xor, "xor slot cleared");
    assertEqual(results.symmetric, emptySlots.symmetric, "symmetric slot cleared");
    assertEqual(results.rsa, emptySlots.rsa, "rsa slot cleared");
    assertEqual(results.padding_oracle, emptySlots.padding_oracle, "padding_oracle slot cleared");
    assertEqual(results.hash, emptySlots.hash, "hash slot cleared");
    assertEqual(results.error, null, "error cleared");
    assertEqual(results.notice, null, "notice cleared");
    assertEqual(results.activeActionKey, null, "activeActionKey cleared");
    assertEqual(results.busy, false, "busy cleared");

    assertEqual(inputs.sharedInput, defaultInputs.sharedInput, "sharedInput reset");
    assertEqual(inputs.xorKey, "", "xorKey reset");
    assertEqual(inputs.xorCrib, "flag{", "xorCrib reset to default");
    assertEqual(inputs.vigenereKey, "SECRET", "vigenereKey reset to default");
    assertEqual(inputs.rsaE, "65537", "rsaE reset to default");
    assertEqual(inputs.poPlaintext, "CTFForge_Padding_Oracle_Sim", "poPlaintext reset to default");

    assertEqual(preResetReq.isCurrent(), false, "in-flight request invalidated by resetSlots");
    assertEqual(guard.hasAnyBusy(), false, "action locks cleared by reset");
    assertEqual(preResetSaveLock!.ownsLock(), false, "old save lock invalidated by reset");
  }
  passed += 1;

  return passed;
}

async function runAllCryptoLabStateTests(): Promise<void> {
  const groupACount = runCryptoLabGroupATests();
  const groupBCount = await runCryptoLabGroupBTests();
  const groupCCount = await runCryptoLabGroupCTests();
  const total = groupACount + groupBCount + groupCCount;
  if (typeof console !== "undefined") {
    console.log(
      `cryptoLabState unit tests passed: ${total}/${total} (Group A: ${groupACount}, Group B: ${groupBCount}, Group C: ${groupCCount})`,
    );
  }
}

void runAllCryptoLabStateTests();
