import "../labs.css";
import { useEffect, useRef, useState } from "react";
import { ClipboardPaste, FileText, Globe, ShieldCheck } from "lucide-react";
import { Badge, Button, Panel } from "../../../components/ui/Primitives";
import { EvidenceSave } from "../EvidenceSave";
import { usePreventFileNavigation } from "../usePreventFileNavigation";
import { inspectHar, inspectHttp } from "./http";
import { inspectJwt, inspectSource, MAX_JWT_INPUT } from "./static";
import { MAX_INPUT, type Inspection, type Observation } from "./types";

const modes = {
  http: { label: "Raw HTTP", hint: "One HTTP request or response with its start line and headers. Bodies are ignored.", inspect: inspectHttp },
  har: { label: "HAR", hint: "A HAR 1.2 archive. Inspect headers from up to 100 entries.", inspect: inspectHar },
  jwt: { label: "JWT", hint: "A compact three-part token. Claims are unverified and their values stay hidden.", inspect: inspectJwt },
  source: { label: "Source", hint: "Review a text snippet for code patterns. Matches are hints and may include comments.", inspect: inspectSource },
};
type Mode = keyof typeof modes;

function example(mode: Mode): string {
  if (mode === "http") return [
    "HTTP/1.1 200 OK", "Content-Type: text/html", "X-Content-Type-Options: nosniff",
    "Access-Control-Allow-Origin: *", "Referrer-Policy: no-referrer", "", "",
  ].join("\r\n");
  if (mode === "har") return JSON.stringify({log: {version: "1.2", entries: [{
    request: {method: "GET", url: "https://example.invalid/", headers: []},
    response: {status: 200, headers: [{name: "X-Content-Type-Options", value: "nosniff"}]},
  }]}});
  if (mode === "source") return 'app.get("/example", showPage);';
  const encode = (value: object) => btoa(JSON.stringify(value)).replace(/=+$/, "");
  return [encode({alg: "none"}), encode({}), ""].join(".");
}

export function WebLabView({ onOpen }: { onOpen: (id: string) => void }) {
  usePreventFileNavigation();
  const [mode, setMode] = useState<Mode>("http");
  const [result, setResult] = useState<Inspection | null>(null);
  const [reviewOnly, setReviewOnly] = useState(false);
  const [selected, setSelected] = useState<Observation | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const version = useRef(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => () => { ++version.current; }, []);

  const active = modes[mode];
  const limit = mode === "jwt" ? MAX_JWT_INPUT : MAX_INPUT;
  const sizeError = mode === "jwt" ? "Choose a token under 16 KiB." : "Choose an input of 1 MiB or less.";

  function clear() {
    ++version.current;
    setError("");
    setSelected(null);
    setResult(null);
    setReviewOnly(false);
    setLoading(false);
  }

  async function inspect(source: File | string) {
    clear();
    const id = version.current;
    if ((typeof source === "string" ? source.length : source.size) > limit) {
      setError(sizeError);
      return;
    }
    setLoading(true);
    try {
      const text = typeof source === "string" ? source
        : new TextDecoder("utf-8", {fatal: true}).decode(await source.arrayBuffer());
      if (id !== version.current) return;
      if (typeof source === "string" && new TextEncoder().encode(text).length > limit) {
        setError(sizeError);
        return;
      }
      setResult(active.inspect(text));
    } catch {
      // Native JSON/decoder errors may include bytes from the original input.
      if (id === version.current) setError("Could not inspect this input. Check the selected format and use UTF-8 text within the stated limits.");
    } finally {
      if (id === version.current) setLoading(false);
    }
  }

  const reviews = result?.observations.filter(row => row.level === "review") ?? [];
  const visible = reviewOnly ? reviews : result?.observations ?? [];
  return (
    <div className="lab-workspace space-y-5">
      <header className="lab-header flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Globe className="size-5 text-cyan-300" /> Web Security Lab
          </h1>
          <p className="mt-1 text-sm text-slate-400">Review captured messages and source files without contacting a site.</p>
        </div>
        <Badge tone="cyan"><ShieldCheck className="mr-1 size-3.5" /> Local inspection</Badge>
      </header>
      <div className="lab-layout">
        <Panel className="lab-input space-y-4 p-4">
          <fieldset>
            <legend className="mb-2 text-sm font-medium text-slate-200">Input format</legend>
            <div className="grid grid-cols-2 gap-2">
              {(Object.keys(modes) as Mode[]).map(key => (
                <Button key={key} aria-pressed={mode === key} variant={key === mode ? "primary" : "secondary"}
                  onClick={() => { if (key !== mode) { clear(); setMode(key); } }}>
                  {modes[key].label}
                </Button>
              ))}
            </div>
          </fieldset>
          <p id="web-format" className="min-h-10 text-sm text-slate-300">{active.hint}</p>
          <div className="relative">
            <ClipboardPaste aria-hidden="true" className="pointer-events-none absolute left-1/2 top-5 size-6 -translate-x-1/2 text-cyan-400" />
            <textarea value="" autoComplete="off" spellCheck={false}
              aria-label="Paste for local inspection" aria-describedby="web-format web-limit"
              placeholder="Paste here to inspect"
              className="lab-drop h-28 w-full resize-none rounded-md border border-dashed border-slate-600 bg-[#06090E] px-2 pt-14 text-center text-sm placeholder:text-slate-400 focus:outline-2 focus:outline-cyan-400"
              onPaste={event => { event.preventDefault(); void inspect(event.clipboardData.getData("text/plain")); }}
              onDrop={event => { event.preventDefault(); void inspect(event.dataTransfer.files[0] ?? event.dataTransfer.getData("text/plain")); }}
              onDragOver={event => event.preventDefault()}
              onChange={() => { clear(); setError("Paste the complete input or choose a local file."); }} />
          </div>
          <input hidden ref={input} type="file" aria-label="Local input file" onChange={e => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void inspect(file);
          }} />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => input.current?.click()}><FileText className="size-4" />Choose file</Button>
            <Button onClick={() => void inspect(example(mode))}>Try example</Button>
          </div>
          <p id="web-limit" className="text-xs leading-5 text-slate-400">
            UTF-8 · {mode === "jwt" ? "16 KiB" : "1 MiB"} maximum. Input is processed here and discarded.
            You can review a single observation before saving it to a challenge.
          </p>
          {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
        </Panel>
        <Panel className="lab-output min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 p-4">
            <h2 className="font-medium text-slate-100">Observations</h2>
            {(result || loading || error) && <Button variant="ghost" onClick={clear}>Clear</Button>}
          </div>
          <div role="status" className={`lab-status ${!result && !loading && !error ? "lab-status-empty" : ""} p-4 text-sm text-slate-300`}>
            {loading ? "Reading local file…" : result ? result.summary :
              error ? "No report available." : "Choose a format and paste text, drop a file, or try an example."}
          </div>
          {result && <>
            <div className="flex flex-wrap items-center gap-2 px-4 pb-4">
              <Button aria-pressed={!reviewOnly} variant={!reviewOnly ? "primary" : "secondary"}
                onClick={() => setReviewOnly(false)}>All ({result.observations.length})</Button>
              <Button aria-pressed={reviewOnly} variant={reviewOnly ? "primary" : "secondary"}
                onClick={() => setReviewOnly(true)}>Review ({reviews.length})</Button>
            </div>
            {result.truncated && <p role="alert" className="px-4 pb-3 text-sm text-amber-300">Partial results. A processing limit was reached. Inspect a smaller sample for complete coverage.</p>}
            {visible.length === 0 && <p className="p-4 text-sm text-slate-400">No matching observations. This check cannot establish safety.</p>}
            <ol className="divide-y divide-slate-800 border-t border-slate-800">
              {visible.map((item, index) => (
                <li key={index} className="space-y-1.5 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={item.level === "review" ? "warn" : item.level === "present" ? "success" : "neutral"}>{item.level}</Badge>
                    <span className="text-xs text-slate-400">{item.location}</span>
                    <Button className="ml-auto text-xs" onClick={() => setSelected(item)}
                      aria-label={`Preview finding for ${item.title} at ${item.location}`}>Preview finding</Button>
                  </div>
                  <h3 className="text-sm font-medium text-slate-100">{item.title}</h3>
                  <p className="text-sm leading-5 text-slate-400">{item.detail}</p>
                </li>
              ))}
            </ol>
          </>}
        </Panel>
      </div>
      {selected && result && <EvidenceSave onClose={() => setSelected(null)} onOpen={onOpen} draft={{
        title: selected.title, category: "web", severity: "info",
        confidence: selected.level === "review" ? "hypothesis" : "info",
        content: selected.detail,
        evidence_json: { format: active.label, location: selected.location, assessment: selected.level, partial: result.truncated },
      }} />}
    </div>
  );
}
