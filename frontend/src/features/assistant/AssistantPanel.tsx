import { useCallback, useEffect, useRef, useState } from "react";
import { MessagesSquare, ShieldCheck } from "lucide-react";
import { Badge, Button } from "../../components/ui/Primitives";
import { apiRequest } from "../../api/client";
import {
  getPrivacyTierBadge,
  sanitizeAssistantDisplayText,
  type AssistantProviderOption,
  type StructuredPreview,
  type StructuredProposal,
} from "./structuredAssistantState";

type Mode = "explain" | "investigate" | "assist";
type PanelTab = "quick" | "structured";
type Preview = { token: string; digest: string; payload: string; provider: "demo"; expires_at: string };
const recommendations = {
  review_headers: "Review captured HTTP headers in the Web Lab.",
  review_metadata: "Inspect file metadata in the Forensics Lab.",
  review_notes: "Review existing findings and notes.",
};
type Proposal = { id: string; recommendation: keyof typeof recommendations; status: "pending" | "approved" | "rejected" };

export function AssistantPanel({ challengeId, actorId }: { challengeId: string; actorId: string }) {
  const [tab, setTab] = useState<PanelTab>("quick");
  const [mode, setMode] = useState<Mode>("explain");

  // Quick Demo state (preserved verbatim for existing behavior & E2E checks)
  const [preview, setPreview] = useState<Preview | null>(null);
  const [proposal, setProposal] = useState<Proposal | null>(null);
  const [history, setHistory] = useState<Proposal[] | null>(null);
  const [offset, setOffset] = useState(0);
  const [consent, setConsent] = useState(false);

  // Structured Single-Turn state
  const [providers, setProviders] = useState<AssistantProviderOption[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>("demo");
  const [question, setQuestion] = useState("");
  const [structuredPreview, setStructuredPreview] = useState<StructuredPreview | null>(null);
  const [structuredConsent, setStructuredConsent] = useState(false);
  const [structuredProposal, setStructuredProposal] = useState<StructuredProposal | null>(null);
  const [structuredHistory, setStructuredHistory] = useState<StructuredProposal[] | null>(null);
  const [structuredNotice, setStructuredNotice] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);

  const discard = useCallback(() => {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    setConsent(false);
    setPreview(null);
    setProposal(null);
    setHistory(null);
    setOffset(0);
    setStructuredPreview(null);
    setStructuredConsent(false);
    setStructuredProposal(null);
    setStructuredHistory(null);
    setStructuredNotice("");
    setError("");
  }, []);

  const loadProviders = useCallback(async () => {
    try {
      const rows = await apiRequest<AssistantProviderOption[]>(
        `/api/v1/challenges/${encodeURIComponent(challengeId)}/assistant/providers`,
        {
          headers: { "X-Expected-Actor": actorId },
          cache: "no-store",
        },
      );
      setProviders(rows);
      if (rows.length && !rows.some((r) => r.profile === selectedProvider)) {
        setSelectedProvider(rows[0]!.profile);
      }
    } catch {
      // Keep default demo fallback silently until user interacts
    }
  }, [actorId, challengeId, selectedProvider]);

  useEffect(() => {
    const hide = () => { if (document.hidden) discard(); };
    document.addEventListener("visibilitychange", hide);
    window.addEventListener("pagehide", discard);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      window.removeEventListener("pagehide", discard);
      pending.current?.abort();
      pending.current = null;
    };
  }, [discard]);

  useEffect(() => {
    if (!preview) return;
    const ms = Date.parse(preview.expires_at) - Date.now();
    const timer = window.setTimeout(() => {
      setPreview(null); setConsent(false); setError("Preview expired. Prepare a new preview.");
    }, Number.isFinite(ms) ? Math.max(0, ms) : 0);
    return () => window.clearTimeout(timer);
  }, [preview]);

  useEffect(() => {
    if (!structuredPreview) return;
    const ms = Date.parse(structuredPreview.expires_at) - Date.now();
    const timer = window.setTimeout(() => {
      setStructuredPreview(null);
      setStructuredConsent(false);
      setError("Structured preview expired. Prepare a new preview.");
    }, Number.isFinite(ms) ? Math.max(0, ms) : 0);
    return () => window.clearTimeout(timer);
  }, [structuredPreview]);

  async function request(action: "preview" | "submit" | "approve" | "reject" | "history", page = 0) {
    if (pending.current) return;
    if (action === "submit" && (!preview || !consent)) return;
    const review = action === "approve" || action === "reject";
    if (review && proposal?.status !== "pending") return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    const base = "/api/v1/challenges/" + encodeURIComponent(challengeId) + "/assistant/";
    const path = action === "history" ? "proposals?offset=" + page :
      review ? "proposals/" + encodeURIComponent(proposal!.id) + "/review" : action;
    const body = review ? { approve: action === "approve" } : action === "preview" ? { mode }
      : action === "submit" ? { confirmed: true, token: preview!.token, digest: preview!.digest } : undefined;
    setPreview(null);
    setConsent(false);
    setProposal(null);
    setHistory(null);
    const options = { method: action === "history" ? "GET" : "POST", body: JSON.stringify(body),
      headers: { "X-Expected-Actor": actorId }, cache: "no-store" as const,
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]) };
    try {
      if (action === "history") {
        const result = await apiRequest<Proposal[]>(base + path, options);
        if (pending.current === controller) { setHistory(result); setOffset(page); }
      } else if (action === "preview") {
        const result = await apiRequest<Preview>(base + path, options);
        if (pending.current === controller && result.provider === "demo") setPreview(result);
      } else {
        const result = await apiRequest<Proposal>(base + path, options);
        if (pending.current === controller) setProposal(result);
      }
    } catch {
      if (pending.current === controller) setError(action === "preview"
        ? "Preview unavailable. Check your challenge access and try again."
        : "Could not confirm the result. Check your session proposals.");
    } finally {
      if (pending.current === controller) { pending.current = null; setBusy(false); }
    }
  }

  async function requestStructured(
    action: "preview" | "submit" | "approve" | "approve_finding" | "reject" | "history",
  ) {
    if (pending.current) return;
    if (action === "submit" && (!structuredPreview || !structuredConsent)) return;
    const isReview = action === "approve" || action === "approve_finding" || action === "reject";
    if (isReview && structuredProposal?.status !== "pending") return;

    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    setStructuredNotice("");

    const base = `/api/v1/challenges/${encodeURIComponent(challengeId)}/assistant/structured/`;
    const path = action === "history"
      ? "proposals?offset=0"
      : isReview
        ? `proposals/${encodeURIComponent(structuredProposal!.id)}/review`
        : action;
    const body = isReview
      ? { approve: action !== "reject", create_finding: action === "approve_finding" }
      : action === "preview"
        ? { mode, provider: selectedProvider, question: question.trim() }
        : action === "submit"
          ? { confirmed: true, token: structuredPreview!.token, digest: structuredPreview!.digest }
          : undefined;

    if (action === "preview" || action === "submit") {
      setStructuredPreview(null);
      setStructuredConsent(false);
      setStructuredProposal(null);
      setStructuredHistory(null);
    } else if (action === "history") {
      setStructuredProposal(null);
      setStructuredHistory(null);
    }

    try {
      const options = {
        method: action === "history" ? "GET" : "POST",
        body: body ? JSON.stringify(body) : undefined,
        headers: { "X-Expected-Actor": actorId },
        cache: "no-store" as const,
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(25_000)]),
      };
      if (action === "history") {
        const result = await apiRequest<StructuredProposal[]>(base + path, options);
        if (pending.current === controller) setStructuredHistory(result);
      } else if (action === "preview") {
        const result = await apiRequest<StructuredPreview>(base + path, options);
        if (pending.current === controller) setStructuredPreview(result);
      } else {
        const result = await apiRequest<StructuredProposal>(base + path, options);
        if (pending.current === controller) {
          setStructuredProposal(result);
          if (result.created_finding_id) {
            setStructuredNotice("Approved and saved redacted Finding to challenge workspace.");
          }
        }
      }
    } catch {
      if (pending.current === controller) {
        setError(
          action === "preview"
            ? "Structured preview unavailable. Verify provider configuration and challenge access."
            : "Could not complete structured assistant request.",
        );
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  const activeProvider = providers.find((p) => p.profile === selectedProvider);
  const activeTierBadge = getPrivacyTierBadge(activeProvider?.tier ?? "local");

  return (
    <details
      className="min-w-0 rounded-lg border p-3 text-sm sm:p-4"
      style={{
        borderColor: "var(--status-info-border)",
        background: "var(--surface-base)",
      }}
      onToggle={(event) => {
        if (event.currentTarget.open) {
          void loadProviders();
        } else {
          discard();
        }
      }}
    >
      <summary className="cursor-pointer font-semibold" style={{ color: "var(--ink-primary)" }}>
        <MessagesSquare
          aria-hidden="true"
          className="mr-2 inline size-4 align-text-bottom"
          style={{ color: "var(--accent-secondary)" }}
        />
        Optional assistant
      </summary>
      <div className="mt-4 space-y-3">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
          <Button
            type="button"
            variant={tab === "quick" ? "primary" : "secondary"}
            disabled={busy}
            onClick={() => {
              discard();
              setTab("quick");
            }}
            className="px-2.5 py-1 text-xs"
          >
            Quick Demo
          </Button>
          <Button
            type="button"
            variant={tab === "structured" ? "primary" : "secondary"}
            disabled={busy}
            onClick={() => {
              discard();
              setTab("structured");
              void loadProviders();
            }}
            className="px-2.5 py-1 text-xs"
          >
            Structured Triage
          </Button>
        </div>

        {tab === "quick" ? (
          <>
            <p className="text-slate-300">
              The local demo suggests a review step using the mode you choose and whether this challenge has files or findings.
            </p>
            <label className="flex items-center gap-3">Mode
              <select
                value={mode}
                disabled={busy}
                onChange={(e) => { discard(); setMode(e.target.value as Mode); }}
                className="rounded border border-slate-700 bg-slate-950 p-2"
              >
                <option value="explain">Explain</option>
                <option value="investigate">Investigate</option>
                <option value="assist">Assist</option>
              </select>
            </label>
            <Button disabled={busy} onClick={() => void request("preview")}>Preview disclosure</Button>
            <Button disabled={busy} onClick={() => void request("history")}>Session proposals</Button>
            {history && <div className="space-y-2">
              {!history.length && <p>No proposals on this page.</p>}
              {history.map((item) => <div key={item.id} className="flex items-center gap-3">
                <Button onClick={() => { setProposal(item); setHistory(null); }}>{recommendations[item.recommendation]}</Button>
                <span>{item.status}</span>
              </div>)}
              {offset > 0 && <Button onClick={() => void request("history", offset - 20)}>Previous proposals</Button>}
              {history.length === 20 && offset + 20 <= 2048 && <Button onClick={() => void request("history", offset + 20)}>More proposals</Button>}
            </div>}
            {preview && <div className="space-y-3 rounded border border-slate-700 p-3">
              <p>Destination <strong>Local demo</strong></p>
              <pre aria-label="Assistant disclosure" className="overflow-auto whitespace-pre-wrap">{preview.payload}</pre>
              <label className="flex items-center gap-2"><input type="checkbox" checked={consent}
                onChange={(e) => setConsent(e.target.checked)} />I approve this disclosure once.</label>
              <Button variant="primary" disabled={!consent || busy} onClick={() => void request("submit")}>Request suggestion</Button>
            </div>}
            {proposal && <div className="space-y-2">
              <p>{recommendations[proposal.recommendation]}</p><p role="status">Proposal {proposal.status}</p>
              {proposal.status === "pending" && <div className="flex gap-2">
                <Button disabled={busy} onClick={() => void request("approve")}>Approve suggestion</Button>
                <Button disabled={busy} onClick={() => void request("reject")}>Reject suggestion</Button>
              </div>}
            </div>}
          </>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-slate-300">
                Single-turn redacted triage (flags, secrets, raw artifacts, and locked hints withheld).
              </p>
              <Badge tone={activeTierBadge.tone}>{activeTierBadge.label}</Badge>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="grid gap-1 text-xs text-slate-300">
                Provider
                <select
                  value={selectedProvider}
                  disabled={busy}
                  onChange={(e) => {
                    discard();
                    setSelectedProvider(e.target.value);
                  }}
                  className="min-w-0 max-w-full rounded border border-slate-700 bg-slate-950 p-2 text-sm text-slate-100"
                >
                  {(providers.length
                    ? providers
                    : [{
                        profile: "demo",
                        label: "Local Triage (Offline)",
                        tier: "local",
                        cost: "free",
                        model_name: "local-structured-v1",
                        external_egress: false,
                        privacy_disclosure: "Zero network egress.",
                      }]
                  ).map((p) => (
                    <option key={p.profile} value={p.profile}>
                      {p.label} ({p.model_name})
                    </option>
                  ))}
                </select>
              </label>

              <label className="grid gap-1 text-xs text-slate-300">
                Triage mode
                <select
                  value={mode}
                  disabled={busy}
                  onChange={(e) => {
                    discard();
                    setMode(e.target.value as Mode);
                  }}
                  className="min-w-0 max-w-full rounded border border-slate-700 bg-slate-950 p-2 text-sm text-slate-100"
                >
                  <option value="explain">Explain</option>
                  <option value="investigate">Investigate</option>
                  <option value="assist">Assist</option>
                </select>
              </label>
            </div>

            {activeProvider ? (
              <p className="rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
                {activeProvider.privacy_disclosure}
              </p>
            ) : null}

            <label className="grid gap-1 text-xs text-slate-300">
              Optional question (max 400 chars, auto-redacted before preview)
              <input
                type="text"
                maxLength={400}
                value={question}
                disabled={busy}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="e.g., What should I inspect first given these entropy badges?"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
              />
            </label>

            <div className="flex flex-wrap gap-2">
              <Button disabled={busy} onClick={() => void requestStructured("preview")}>
                Preview structured disclosure
              </Button>
              <Button disabled={busy} onClick={() => void requestStructured("history")}>
                Structured history
              </Button>
            </div>

            {structuredPreview ? (
              <div className="space-y-3 rounded-lg border border-slate-600 bg-slate-950/70 p-3 sm:p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-200">
                    Destination: {structuredPreview.provider_label}
                  </span>
                  <Badge tone={structuredPreview.external_egress ? "warn" : "success"}>
                    {structuredPreview.external_egress ? "EXTERNAL EGRESS" : "LOCAL ONLY"}
                  </Badge>
                </div>
                <dl className="grid gap-px overflow-hidden rounded-md border border-slate-700 bg-slate-700">
                  <div className="grid gap-1 bg-[#101b29] px-3 py-2 sm:grid-cols-[5rem_1fr]">
                    <dt className="text-xs font-semibold text-slate-300">Endpoint:</dt>
                    <dd className="min-w-0 break-all font-mono text-sm text-cyan-100">{structuredPreview.destination_endpoint}</dd>
                  </div>
                  <div className="grid gap-1 bg-[#101b29] px-3 py-2 sm:grid-cols-[5rem_1fr]">
                    <dt className="text-xs font-semibold text-slate-300">Model:</dt>
                    <dd className="min-w-0 break-all font-mono text-sm text-cyan-100">{structuredPreview.model_name}</dd>
                  </div>
                </dl>
                <p className="text-xs text-slate-300">{structuredPreview.privacy_disclosure}</p>
                <p className="font-mono text-[11px] text-slate-400">
                  SHA-256: {structuredPreview.digest.slice(0, 16)}… · Redacted fields: {structuredPreview.redacted_fields}
                </p>
                <pre
                  aria-label="Structured assistant disclosure"
                  className="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-slate-800 bg-[#06090E] p-2 text-xs text-slate-200"
                >
                  {structuredPreview.payload}
                </pre>
                <label className="flex items-center gap-2 rounded-md border border-amber-400/30 bg-amber-400/5 p-2.5 text-xs leading-relaxed text-amber-100">
                  <input
                    type="checkbox"
                    checked={structuredConsent}
                    onChange={(e) => setStructuredConsent(e.target.checked)}
                  />
                  <ShieldCheck aria-hidden="true" className="size-4 shrink-0" />
                  I approve sending this redacted disclosure once.
                </label>
                <Button
                  variant="primary"
                  disabled={!structuredConsent || busy}
                  onClick={() => void requestStructured("submit")}
                >
                  Request structured advice
                </Button>
              </div>
            ) : null}

            {structuredProposal ? (
              <div className="space-y-3 rounded border border-slate-700 bg-slate-950/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">
                    {sanitizeAssistantDisplayText(structuredProposal.summary)}
                  </span>
                  <Badge tone={structuredProposal.status === "approved" ? "success" : structuredProposal.status === "rejected" ? "danger" : "cyan"}>
                    {structuredProposal.status}
                  </Badge>
                </div>
                <p className="whitespace-pre-wrap text-xs leading-relaxed text-slate-300">
                  {sanitizeAssistantDisplayText(structuredProposal.explanation)}
                </p>
                {structuredProposal.next_steps.length ? (
                  <div>
                    <div className="mb-1 text-xs font-semibold text-slate-200">Next steps</div>
                    <ol className="list-inside list-decimal space-y-1 text-xs text-slate-300">
                      {structuredProposal.next_steps.map((step, idx) => (
                        <li key={idx}>{sanitizeAssistantDisplayText(step)}</li>
                      ))}
                    </ol>
                  </div>
                ) : null}
                {structuredProposal.evidence_refs.length ? (
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-slate-200">Evidence references</div>
                    <ul className="list-inside list-disc text-xs text-slate-400">
                      {structuredProposal.evidence_refs.map((ref, idx) => (
                        <li key={idx}>{sanitizeAssistantDisplayText(ref)}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {structuredProposal.status === "pending" ? (
                  <div className="flex flex-wrap gap-2 pt-1">
                    <Button disabled={busy} onClick={() => void requestStructured("approve")}>
                      Approve advice
                    </Button>
                    <Button variant="primary" disabled={busy} onClick={() => void requestStructured("approve_finding")}>
                      Approve &amp; Save as Finding
                    </Button>
                    <Button variant="danger" disabled={busy} onClick={() => void requestStructured("reject")}>
                      Reject
                    </Button>
                  </div>
                ) : null}
              </div>
            ) : null}

            {structuredHistory ? (
              <div className="space-y-2 rounded border border-slate-800 p-3">
                {!structuredHistory.length ? <p className="text-xs text-slate-400">No structured proposals in this session.</p> : null}
                {structuredHistory.map((item) => (
                  <div key={item.id} className="flex items-center justify-between gap-2 text-xs">
                    <Button
                      onClick={() => {
                        setStructuredProposal(item);
                        setStructuredHistory(null);
                      }}
                      className="text-left"
                    >
                      {sanitizeAssistantDisplayText(item.summary)}
                    </Button>
                    <span className="font-mono text-slate-400">{item.status}</span>
                  </div>
                ))}
              </div>
            ) : null}

            {structuredNotice ? (
              <p role="status" className="text-xs text-emerald-300">{structuredNotice}</p>
            ) : null}
          </div>
        )}

        {busy && <p role="status">Processing request…</p>}
        {error && <p role="alert" className="text-amber-300">{error}</p>}
      </div>
    </details>
  );
}
