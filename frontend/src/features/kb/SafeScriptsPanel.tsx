import { useCallback, useEffect, useState, type FormEvent } from "react";
import { CheckCircle2, Play, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { ChallengeFile, SafeScript, ScriptRunResult } from "../../types/api";
import { Badge, Button, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";

const STARTER_CODE = `import hashlib
print("Input length:", len(INPUT_BYTES))
print("SHA-256:", hashlib.sha256(INPUT_BYTES).hexdigest())
`;

export function SafeScriptsPanel({
  challengeId,
  files,
  archived,
}: {
  challengeId: string;
  files: ChallengeFile[];
  archived: boolean;
}) {
  const [scripts, setScripts] = useState<SafeScript[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [code, setCode] = useState(STARTER_CODE);

  const [selectedFileId, setSelectedFileId] = useState<string>("");
  const [inputText, setInputText] = useState("");
  const [lastRun, setLastRun] = useState<ScriptRunResult | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listScripts(challengeId);
      setScripts(res.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load scripts");
    } finally {
      setLoading(false);
    }
  }, [challengeId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (archived) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.createScript(challengeId, {
        name: name.trim(),
        description: description.trim(),
        language: "python",
        code,
      });
      setName("");
      setDescription("");
      setCode(STARTER_CODE);
      setNotice("Script validated against offline AST policy and saved as unapproved draft.");
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Script rejected by policy");
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(script: SafeScript) {
    if (archived) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.approveScript(challengeId, script.id, script.code_sha256);
      setNotice(`Approved exact SHA-256 ${script.code_sha256.slice(0, 12)} for offline execution.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRun(script: SafeScript) {
    if (archived || !script.is_approved) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    setLastRun(null);
    try {
      const result = await api.runScript(challengeId, script.id, {
        expected_sha256: script.code_sha256,
        file_id: selectedFileId || null,
        input_text: selectedFileId ? "" : inputText,
      });
      setLastRun(result);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Script execution failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(scriptId: string) {
    if (archived) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.deleteScript(challengeId, scriptId);
      setNotice("Script removed.");
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete script");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-sm font-semibold text-slate-100">Hash-Bound Offline Safe Scripts</h3>
        <p className="text-xs text-slate-400">
          AST-interpreted pure-data Python subset (math, hashlib, base64, struct, zlib, re, json, etc.)
          executed in a resource-limited offline subprocess with explicit SHA-256 approval and fail-closed
          output redaction. No raw CPython bytecode execution, filesystem, or network APIs.
        </p>
      </div>

      {archived ? (
        <div role="status" className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          Challenge is archived — script creation, approval, and execution are disabled.
        </div>
      ) : null}

      {error ? (
        <div role="alert" className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div role="status" className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          {notice}
        </div>
      ) : null}

      {!archived ? (
        <Panel className="space-y-3 p-4">
          <h4 className="text-xs font-semibold text-slate-200">New Offline Python Helper</h4>
          <form onSubmit={handleCreate} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <Input
                placeholder="Script name (e.g., XOR Key Helper)"
                value={name}
                disabled={busy}
                onChange={(e) => setName(e.target.value)}
                required
              />
              <Input
                placeholder="Short description"
                value={description}
                disabled={busy}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <textarea
              rows={6}
              aria-label="Safe Python script code"
              value={code}
              disabled={busy}
              onChange={(e) => setCode(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] p-3 font-mono text-xs text-slate-100"
              required
            />
            <Button type="submit" variant="primary" disabled={busy}>
              <Plus className="h-3.5 w-3.5" />
              Validate & Save Draft
            </Button>
          </form>
        </Panel>
      ) : null}

      <Panel className="space-y-3 p-4 text-xs">
        <div className="font-semibold text-slate-200">Execution Input (passed as INPUT_BYTES / INPUT_TEXT)</div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <select
            aria-label="Optional challenge file input"
            value={selectedFileId}
            disabled={archived || busy}
            onChange={(e) => setSelectedFileId(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-2 text-xs text-slate-200 disabled:opacity-50"
          >
            <option value="">Use inline text input</option>
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {toSafePlainTextDisplay(f.original_filename)} ({f.size_bytes} B)
              </option>
            ))}
          </select>
          <Input
            aria-label="Inline script text input"
            placeholder="Inline text input (when no file is selected)"
            value={inputText}
            disabled={archived || busy || Boolean(selectedFileId)}
            onChange={(e) => setInputText(e.target.value)}
          />
        </div>
      </Panel>

      {loading ? (
        <Skeleton className="h-24 w-full" />
      ) : scripts.length === 0 ? (
        <p className="text-xs text-slate-500">No safe scripts created for this challenge yet.</p>
      ) : (
        <div className="space-y-3">
          {scripts.map((sc) => (
            <Panel key={sc.id} className="space-y-2.5 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-100">{toSafePlainTextDisplay(sc.name)}</span>
                  <Badge tone={sc.is_approved ? "success" : "warn"}>
                    {sc.is_approved ? "approved" : "unapproved"}
                  </Badge>
                  <span className="font-mono text-[10px] text-slate-500">
                    sha256:{sc.code_sha256.slice(0, 16)}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {!sc.is_approved && !archived ? (
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleApprove(sc)}
                      className="px-2.5 py-1 text-xs"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Approve Hash
                    </Button>
                  ) : null}
                  <Button
                    variant="primary"
                    disabled={busy || archived || !sc.is_approved}
                    onClick={() => void handleRun(sc)}
                    className="px-2.5 py-1 text-xs"
                  >
                    <Play className="h-3.5 w-3.5" />
                    Run Offline
                  </Button>
                  {!archived ? (
                    <Button
                      variant="ghost"
                      disabled={busy}
                      aria-label={`Delete script ${sc.name}`}
                      onClick={() => void handleDelete(sc.id)}
                      className="px-2 py-1 text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  ) : null}
                </div>
              </div>
              {sc.description ? <p className="text-slate-400">{toSafePlainTextDisplay(sc.description)}</p> : null}
              <pre className="max-h-40 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2.5 font-mono text-[11px] text-slate-200">
                {toSafePlainTextDisplay(sc.code)}
              </pre>
            </Panel>
          ))}
        </div>
      )}

      {lastRun ? (
        <Panel className="space-y-2 p-4 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-cyan-400" />
            <span className="font-semibold text-slate-100">Execution Result</span>
            <Badge tone={lastRun.status === "succeeded" ? "success" : "warn"}>{lastRun.status}</Badge>
            <span className="font-mono text-[10px] text-slate-400">
              exit={lastRun.exit_code ?? "n/a"} · sha256:{lastRun.code_sha256.slice(0, 12)}
            </span>
          </div>
          {lastRun.stdout ? (
            <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2.5 font-mono text-[11px] text-emerald-200">
              {toSafePlainTextDisplay(lastRun.stdout)}
            </pre>
          ) : null}
          {lastRun.stderr ? (
            <pre className="max-h-40 overflow-auto rounded border border-rose-900/60 bg-[#06090E] p-2.5 font-mono text-[11px] text-rose-200">
              {toSafePlainTextDisplay(lastRun.stderr)}
            </pre>
          ) : null}
        </Panel>
      ) : null}
    </div>
  );
}
