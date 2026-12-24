import "../labs.css";
import { useEffect, useRef, useState } from "react";
import { Binary, FileSearch } from "lucide-react";
import { Badge, Button, Panel } from "../../../components/ui/Primitives";
import { EvidenceSave } from "../EvidenceSave";
import { usePreventFileNavigation } from "../usePreventFileNavigation";
import { exampleHeader, inspectBinary, MAX_BINARY } from "./inspect";
import type { BinaryMetadata } from "./types";

export function BinaryLabView({ onOpen, onChallenges }: {
  onOpen: (id: string) => void;
  onChallenges: () => void;
}) {
  usePreventFileNavigation();
  const input = useRef<HTMLInputElement>(null);
  const reader = useRef<FileReader | null>(null);
  const [result, setResult] = useState<BinaryMetadata | null>(null);
  const [example, setExample] = useState(false);
  const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState(false);
  const [error, setError] = useState("");
  function abortRead() {
    const task = reader.current;
    reader.current = null;
    task?.abort();
  }
  useEffect(() => abortRead, []);

  function clear() {
    abortRead();
    setResult(null);
    setExample(false);
    setPreview(false);
    setLoading(false);
    setError("");
  }

  function inspect(file: File) {
    clear();
    if (file.size > MAX_BINARY || !file.size) {
      setError("Choose a nonempty file up to 16 MiB.");
      return;
    }
    const task = new FileReader();
    reader.current = task;
    setLoading(true);
    task.onloadend = () => {
      if (reader.current !== task || task.readyState !== FileReader.DONE) return;
      reader.current = null;
      setLoading(false);
      if (!(task.result instanceof ArrayBuffer)) {
        setError("File read interrupted. Choose the file again.");
        return;
      }
      try {
        setResult(inspectBinary(task.result));
      } catch {
        setError("Unsupported or malformed file. Choose an ELF or PE file with complete headers.");
      }
    };
    task.readAsArrayBuffer(file);
  }

  return (
    <div className="lab-workspace space-y-5">
      <header className="lab-header flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Binary aria-hidden className="size-5 text-cyan-300" /> Binary Analysis Lab
          </h1>
          <p className="mt-1 text-sm text-slate-400">Read file structure in your browser. Files stay local and never run.</p>
        </div>
        <Badge tone="neutral">Offline inspection</Badge>
      </header>
      <div className="lab-layout">
        <div className="space-y-4">
          <Panel className="lab-input space-y-4 p-4">
            <h2 className="font-medium text-slate-100">Local file</h2>
            <input hidden type="file" ref={input} aria-label="Local binary file" onChange={event => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (file) inspect(file);
            }} />
            <button type="button" onClick={() => input.current?.click()}
              onDragOver={event => event.preventDefault()}
              onDrop={event => {
                event.preventDefault();
                const files = event.dataTransfer.files;
                if (files.length === 1) inspect(files[0]!);
                else { clear(); setError("Drop one file at a time."); }
              }}
              className="lab-drop flex w-full flex-col items-center gap-2 rounded-lg border border-dashed border-slate-600 bg-[#06090E] p-6 text-sm text-slate-200 hover:border-cyan-400 focus-visible:outline-cyan-400">
              <FileSearch className="size-6 text-cyan-300" aria-hidden />
              Choose or drop a file
              <span className="text-xs text-slate-400">ELF or PE · up to 16 MiB</span>
            </button>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => {
                clear();
                setResult(inspectBinary(exampleHeader()));
                setExample(true);
              }}>Try example</Button>
              {(loading || result || error) && <Button variant="ghost" onClick={clear}>Clear</Button>}
            </div>
            {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
          </Panel>
          <Panel className="space-y-3 p-4">
            <h2 className="font-medium text-slate-100">Challenge tools</h2>
            <p className="text-sm leading-6 text-slate-400">For file identification or string extraction, open a challenge and choose a separately uploaded file. Leaving this lab clears your local results.</p>
            <Button onClick={onChallenges}>Browse challenges</Button>
          </Panel>
        </div>
        <Panel className="lab-output min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 p-4">
            <h2 className="font-medium text-slate-100">File structure</h2>
            {result && !example && <Button variant="primary" onClick={() => setPreview(true)}>Preview finding</Button>}
          </div>
          <div role="status" className={`lab-status ${!result && !loading && !error ? "lab-status-empty" : ""} p-4 text-sm text-slate-300`}>
            {loading ? "Reading local file…" : result ?
              <>{example && "Example · "}{result.format} · {result.architecture} · {result.bits}-bit · {result.endian} endian · {result.kind}</>
              : error ? "No report available." : "Choose a file or try the synthetic ELF header."}
          </div>
          {result && <>
            {result.partial && <p role="alert" className="px-4 pb-4 text-sm text-amber-300">Partial results. Some tables or strings were sampled or unavailable.</p>}
            <dl className="grid gap-px border-y border-slate-800 bg-slate-800 sm:grid-cols-2">
              {result.facts.map((entry, i) => (
                <div className="bg-[#0D131C] px-4 py-3" key={i}>
                  <dt className="mb-1 text-xs text-slate-400">{entry.label}</dt>
                  <dd className="break-words text-sm text-slate-100">{entry.value}</dd>
                </div>
              ))}
            </dl>
            <p className="p-4 text-xs leading-5 text-slate-400">Header indicators cannot establish runtime protection or safety. String counts include runs of at least four printable ASCII characters. Names and string values stay hidden.</p>
          </>}
        </Panel>
      </div>
      {preview && result && !example && <EvidenceSave onClose={() => setPreview(false)} onOpen={onOpen} draft={{
        title: result.format + " file structure", category: "binary", severity: "info", confidence: "info",
        content: [result.architecture, result.bits + "-bit", result.endian + " endian", result.kind,
          result.partial ? "Partial static inspection" : "Static inspection"].join(" · "),
        evidence_json: { ...result },
      }} />}
    </div>
  );
}
