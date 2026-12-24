import { useCallback, useEffect, useRef, useState } from "react";
import { KeyRound, SlidersHorizontal } from "lucide-react";
import { apiRequest } from "../../api/client";
import { Badge, Button, Panel } from "../../components/ui/Primitives";
import { isRbacForbiddenError } from "../auth/sessionExpiryState";
import {
  canSaveProviderProfile,
  getPrivacyTierBadge,
  type ProviderProfileStatus,
} from "../assistant/structuredAssistantState";

const endpoint = "/api/v1/settings/assistant/providers";
const profilesEndpoint = "/api/v1/settings/assistant/profiles";
const labels = new Map([
  ["gemini", "Gemini"], ["groq", "Groq"], ["deepseek", "DeepSeek"],
  ["openrouter", "OpenRouter"], ["openai", "OpenAI"], ["ollama", "Ollama"],
  ["lm_studio", "LM Studio"], ["custom", "Custom OpenAI-compatible"],
]);
type Provider = { profile: string; has_credential: boolean };

export function ProviderCredentialSettings({ actorId, onRbacForbidden }: {
  actorId: string;
  onRbacForbidden?: () => void;
}) {
  const [profiles, setProfiles] = useState<Provider[]>([]);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const pending = useRef<AbortController | null>(null);

  // Live/local privacy-aware provider profiles state
  const [liveProfiles, setLiveProfiles] = useState<ProviderProfileStatus[]>([]);
  const [selectedLive, setSelectedLive] = useState("");
  const [liveEnabled, setLiveEnabled] = useState(false);
  const [liveModel, setLiveModel] = useState("");
  const [liveBaseUrl, setLiveBaseUrl] = useState("");
  const [liveAck, setLiveAck] = useState(false);
  const [liveNotice, setLiveNotice] = useState("");
  const [liveError, setLiveError] = useState("");
  const liveKeyInput = useRef<HTMLInputElement>(null);

  const attachInput = useCallback((field: HTMLInputElement | null) => {
    input.current = field;
    if (field) return () => {
      field.value = "";
      input.current = null;
    };
  }, []);

  const syncFormFromProfile = useCallback((item: ProviderProfileStatus | undefined) => {
    if (!item) return;
    setLiveEnabled(item.is_enabled);
    setLiveModel(item.model_name);
    setLiveBaseUrl(item.base_url ?? "");
    setLiveAck(item.retention_acknowledged);
    if (liveKeyInput.current) liveKeyInput.current.value = "";
  }, []);

  const load = useCallback(async () => {
    if (pending.current || document.hidden) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    setLiveError("");
    try {
      const [rows, liveRows] = await Promise.all([
        apiRequest<Provider[]>(endpoint, {
          headers: { "X-Expected-Actor": actorId },
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]),
          cache: "no-store",
        }),
        apiRequest<ProviderProfileStatus[]>(profilesEndpoint, {
          headers: { "X-Expected-Actor": actorId },
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]),
          cache: "no-store",
        }),
      ]);
      if (controller.signal.aborted) return;
      const available = rows.filter(row => labels.has(row.profile) && typeof row.has_credential === "boolean");
      setProfiles(available);
      setSelected(available[0]?.profile ?? "");
      setLiveProfiles(liveRows);
      const firstLive = liveRows[0];
      if (firstLive) {
        setSelectedLive(firstLive.profile);
        syncFormFromProfile(firstLive);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setError("Could not load provider credential status.");
      if (isRbacForbiddenError(err)) onRbacForbidden?.();
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }, [actorId, onRbacForbidden, syncFormFromProfile]);

  useEffect(() => {
    function discard() {
      pending.current?.abort();
      pending.current = null;
      if (input.current) input.current.value = "";
      if (liveKeyInput.current) liveKeyInput.current.value = "";
      setProfiles([]);
      setSelected("");
      setLiveProfiles([]);
      setSelectedLive("");
      setBusy(false);
      setNotice("");
      setError("");
      setLiveNotice("");
      setLiveError("");
    }
    const visibility = () => { if (document.hidden) discard(); else void load(); };
    const restore = (event: PageTransitionEvent) => { if (event.persisted) void load(); };
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pagehide", discard);
    window.addEventListener("pageshow", restore);
    void load();
    return () => {
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pagehide", discard);
      window.removeEventListener("pageshow", restore);
      discard();
    };
  }, [load]);

  async function save(clear: boolean) {
    const field = input.current;
    if (!field || !selected || pending.current || document.hidden) return;
    if (!clear && !field.reportValidity()) return;
    const body = JSON.stringify({ profile: selected, credential: clear ? null : field.value });
    field.value = "";
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const row = await apiRequest<Provider>(endpoint, {
        method: "PUT", headers: { "X-Expected-Actor": actorId }, body,
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]),
        cache: "no-store",
      });
      if (controller.signal.aborted) return;
      if (row.profile !== selected || typeof row.has_credential !== "boolean") throw new Error();
      setProfiles(items => items.map(item => item.profile === selected ? { ...item, has_credential: row.has_credential } : item));
      setNotice(row.has_credential ? "Credential stored." : "Credential cleared.");
    } catch (err) {
      if (controller.signal.aborted) return;
      setError("Could not confirm the update. Reload provider status before trying again.");
      setProfiles([]);
      setSelected("");
      if (isRbacForbiddenError(err)) onRbacForbidden?.();
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  async function saveLiveProfile(clearKey: boolean) {
    const current = liveProfiles.find((p) => p.profile === selectedLive);
    if (!current || pending.current || document.hidden) return;
    const rawKey = liveKeyInput.current?.value ?? "";
    const gate = canSaveProviderProfile({
      profile: current,
      isEnabled: liveEnabled,
      retentionAcknowledged: liveAck,
      hasNewApiKey: Boolean(rawKey) && !clearKey,
      clearApiKey: clearKey,
    });
    if (!gate.ok) {
      setLiveError(gate.reason ?? "Invalid provider profile configuration.");
      return;
    }

    const payload: Record<string, unknown> = {
      profile: current.profile,
      is_enabled: liveEnabled,
      model_name: liveModel.trim() || current.model_name,
      acknowledge_retention_policy: liveAck,
      clear_api_key: clearKey,
    };
    if (["ollama", "lm_studio", "custom"].includes(current.profile)) {
      payload.base_url = liveBaseUrl.trim() || null;
    }
    if (!clearKey && rawKey) {
      payload.api_key = rawKey;
    }
    if (liveKeyInput.current) liveKeyInput.current.value = "";

    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setLiveNotice("");
    setLiveError("");
    try {
      const updated = await apiRequest<ProviderProfileStatus>(profilesEndpoint, {
        method: "PUT",
        headers: { "X-Expected-Actor": actorId },
        body: JSON.stringify(payload),
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]),
        cache: "no-store",
      });
      if (controller.signal.aborted) return;
      setLiveProfiles((items) => items.map((i) => (i.profile === updated.profile ? updated : i)));
      syncFormFromProfile(updated);
      setLiveNotice(`Saved ${updated.label} profile.`);
    } catch (err) {
      if (controller.signal.aborted) return;
      setLiveError(err instanceof Error ? err.message : "Failed to save provider profile.");
      if (isRbacForbiddenError(err)) onRbacForbidden?.();
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  const profile = profiles.find(item => item.profile === selected);
  const liveProfile = liveProfiles.find((item) => item.profile === selectedLive);
  const liveBadge = liveProfile ? getPrivacyTierBadge(liveProfile.tier) : null;

  return (
    <div className="space-y-4">
      <Panel className="min-w-0 space-y-3 p-4 sm:p-5">
        <h2 className="flex items-center gap-2.5 text-base font-semibold text-slate-100">
          <KeyRound aria-hidden="true" className="size-8 shrink-0 rounded-lg border border-cyan-400/25 bg-cyan-400/10 p-1.5 text-cyan-300" />
          Assistant provider credentials
        </h2>
        <p className="text-xs text-slate-400">These profiles use mock transports. Saving a credential keeps the assistant offline.</p>
        {profile ? (
          <form className="grid gap-3 sm:grid-cols-2" onSubmit={event => { event.preventDefault(); void save(false); }}>
            <label className="grid min-w-0 gap-1.5 text-sm">Mock provider profile
              <select value={selected} disabled={busy} className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2"
                onChange={event => {
                  if (input.current) input.current.value = "";
                  setSelected(event.target.value);
                  setNotice("");
                }}>
                {profiles.map(row => <option key={row.profile} value={row.profile}>{labels.get(row.profile)}</option>)}
              </select>
            </label>
            <label className="grid min-w-0 gap-1.5 text-sm">Provider credential
              <input type="password" required ref={attachInput} autoComplete="off" disabled={busy} spellCheck={false}
                maxLength={1024} pattern="[!-~]+" title="Use 1 to 1024 printable ASCII characters without spaces."
                className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2" />
            </label>
            <p className="text-xs text-slate-300 sm:col-span-2">{profile.has_credential ? "Credential on file." : "No credential on file."}</p>
            <div className="flex flex-wrap gap-2 sm:col-span-2">
              <Button type="submit" variant="primary" disabled={busy}>Save credential</Button>
              <Button type="button" disabled={busy || !profile.has_credential} onClick={() => void save(true)}>Clear stored credential</Button>
            </div>
          </form>
        ) : busy ? <p role="status">Loading provider status…</p> : !error ? <p>No mock profiles available.</p> : null}
        {notice && <p role="status" className="text-xs text-emerald-300">{notice}</p>}
        {error && <div className="space-y-2"><p role="alert" className="text-xs text-rose-300">{error}</p>
          <Button type="button" disabled={busy} onClick={() => void load()}>Reload provider status</Button></div>}
      </Panel>

      <Panel className="min-w-0 space-y-3 p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2.5 text-base font-semibold text-slate-100">
            <SlidersHorizontal aria-hidden="true" className="size-8 shrink-0 rounded-lg border border-violet-400/25 bg-violet-400/10 p-1.5 text-violet-300" />
            Optional Privacy-Aware AI Provider Profiles
          </h2>
          {liveBadge ? <Badge tone={liveBadge.tone}>{liveBadge.label}</Badge> : null}
        </div>
        <p className="text-xs text-slate-400">
          Configure optional local (Ollama/LM Studio) or privacy-gated cloud providers for Structured Triage. Only redacted summaries are ever previewed or sent with single-use consent.
        </p>
        {liveProfile ? (
          <form
            className="space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              void saveLiveProfile(false);
            }}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="grid min-w-0 gap-1.5 text-sm">
                Live provider profile
                <select
                  value={selectedLive}
                  disabled={busy}
                  onChange={(event) => {
                    const next = liveProfiles.find((p) => p.profile === event.target.value);
                    setSelectedLive(event.target.value);
                    setLiveNotice("");
                    setLiveError("");
                    syncFormFromProfile(next);
                  }}
                  className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2"
                >
                  {liveProfiles.map((p) => (
                    <option key={p.profile} value={p.profile}>
                      {p.label} ({p.is_enabled ? "enabled" : "disabled"})
                    </option>
                  ))}
                </select>
              </label>

              <label className="grid min-w-0 gap-1.5 text-sm">
                Model name
                <input
                  type="text"
                  value={liveModel}
                  disabled={busy}
                  maxLength={128}
                  onChange={(e) => setLiveModel(e.target.value)}
                  className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2"
                />
              </label>
            </div>

            <p className="rounded-md border border-violet-400/25 bg-violet-400/5 px-3 py-2.5 text-xs leading-relaxed text-slate-200">
              {liveProfile.privacy_disclosure}
            </p>

            {["ollama", "lm_studio", "custom"].includes(liveProfile.profile) ? (
              <label className="grid min-w-0 gap-1.5 text-sm">
                Endpoint Base URL (loopback HTTP or public HTTPS)
                <input
                  type="text"
                  value={liveBaseUrl}
                  disabled={busy}
                  maxLength={256}
                  onChange={(e) => setLiveBaseUrl(e.target.value)}
                  placeholder="http://127.0.0.1:11434"
                  className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2 font-mono text-xs"
                />
              </label>
            ) : null}

            <label className="grid min-w-0 gap-1.5 text-sm">
              Provider API key (optional for local; encrypted at rest)
              <input
                type="password"
                ref={liveKeyInput}
                autoComplete="off"
                disabled={busy}
                spellCheck={false}
                maxLength={1024}
                className="min-w-0 max-w-full rounded-md border border-slate-700 bg-slate-950 p-2"
              />
            </label>
            <p className="text-xs text-slate-300">
              {liveProfile.has_api_key ? "Encrypted API key on file." : "No API key on file."}
            </p>

            <label className="flex items-center gap-2 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={liveEnabled}
                disabled={busy}
                onChange={(e) => setLiveEnabled(e.target.checked)}
              />
              Enable {liveProfile.label} for Structured Triage
            </label>

            {liveProfile.blocked_by_default ? (
              <label className="flex items-center gap-2 rounded-md border border-amber-400/30 bg-amber-400/5 p-2.5 text-xs text-amber-200">
                <input
                  type="checkbox"
                  checked={liveAck}
                  disabled={busy}
                  onChange={(e) => setLiveAck(e.target.checked)}
                />
                I acknowledge the data retention / training policy disclosure above.
              </label>
            ) : null}

            <div className="flex flex-wrap gap-2">
              <Button type="submit" variant="primary" disabled={busy}>
                Save provider profile
              </Button>
              <Button
                type="button"
                disabled={busy || !liveProfile.has_api_key}
                onClick={() => void saveLiveProfile(true)}
              >
                Clear API key
              </Button>
            </div>
          </form>
        ) : null}
        {liveNotice ? <p role="status" className="text-xs text-emerald-300">{liveNotice}</p> : null}
        {liveError ? <p role="alert" className="text-xs text-rose-300">{liveError}</p> : null}
      </Panel>
    </div>
  );
}
