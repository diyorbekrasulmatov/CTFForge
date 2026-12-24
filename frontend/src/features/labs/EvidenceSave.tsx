import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useAppearance } from "../appearance/AppearanceContext";
import { ALL_INTERFACE_IDS, INTERFACE_METADATA, isInterfaceId } from "../appearance/appearanceState";
import { api } from "../../api/client";
import type { Challenge } from "../../types/api";
import { Button } from "../../components/ui/Primitives";
import { buildChallengePickerQueryParams, CHALLENGE_PICKER_PAGE_SIZE } from "../challenges/challengePickerState";

type Draft = Parameters<typeof api.createFinding>[1];

export function EvidenceSave({ draft, onClose, onOpen }: {
  draft: Draft;
  onClose: () => void;
  onOpen: (id: string) => void;
}) {
  const { interfaceId, setInterfaceId } = useAppearance();
  const dialog = useRef<HTMLDialogElement>(null);
  const sending = useRef(false);
  const [page, setPage] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const [options, setOptions] = useState<Challenge[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState("");
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "saving" | "saved" | "uncertain">("loading");

  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);

  useEffect(() => {
    let active = true;
    setStatus("loading");
    setSelected("");
    setOptions([]);
    void api.listChallenges(buildChallengePickerQueryParams({
      offset: page * CHALLENGE_PICKER_PAGE_SIZE,
    })).then((res) => {
      if (!active) return;
      setOptions(res.items);
      setTotal(res.meta.total);
      setStatus("ready");
    }).catch(() => { if (active) setStatus("error"); });
    return () => { active = false; };
  }, [page, attempt]);

  async function save() {
    if (sending.current || status !== "ready" || !options.some((c) => c.id === selected)) return;
    sending.current = true;
    setStatus("saving");
    try {
      await api.createFinding(selected, draft, AbortSignal.timeout(15_000));
      setStatus("saved");
    } catch {
      // A dropped response is not proof of rollback. Avoid automatic retries.
      setStatus("uncertain");
    } finally {
      sending.current = false;
    }
  }

  return createPortal(
    <dialog ref={dialog} aria-labelledby="save-evidence-title"
      className="m-auto w-[min(34rem,94vw)] rounded-xl border p-5 text-sm backdrop:bg-black/75"
      style={{
        borderColor: "var(--border-default)",
        background: "var(--surface-subtle)",
        color: "var(--ink-primary)",
        boxShadow: "var(--shadow-window)",
      }}
      onCancel={(event) => { event.preventDefault(); if (!sending.current) onClose(); }}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="save-evidence-title" className="text-lg font-semibold">Review finding</h2>
        <select aria-label="Switch interface while reviewing finding" className="ui-input w-auto px-2 py-1 text-xs"
          value={interfaceId} onChange={(e) => {
            if (isInterfaceId(e.target.value)) setInterfaceId(e.target.value);
          }}>
          {ALL_INTERFACE_IDS.map((id) => <option key={id} value={id}>{INTERFACE_METADATA[id].name}</option>)}
        </select>
      </div>
      <p className="mt-1 text-xs" style={{ color: "var(--ink-muted)" }}>Saving sends this record to your CTFForge workspace.</p>
      <pre
        className="my-4 max-h-[35vh] overflow-auto whitespace-pre-wrap break-words rounded-md border p-3 text-xs"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-code)", color: "var(--ink-primary)" }}
      >{JSON.stringify(draft, null, 2)}</pre>
      {status === "loading" ? <p role="status">Loading challenges…</p>
        : status === "error" ? <div role="alert">Could not load challenges. <Button onClick={() => setAttempt(attempt + 1)}>Retry</Button></div>
        : <>
          <label htmlFor="finding-target" className="mb-1 block font-medium">Destination challenge</label>
          <select id="finding-target" value={selected} disabled={status !== "ready"}
            className="w-full rounded-md border border-slate-700 bg-slate-950 p-2"
            onChange={(event) => setSelected(event.target.value)}>
            <option value="">{options.length ? "Select a challenge" : "No active challenges on this page"}</option>
            {options.map((c) => <option key={c.id} value={c.id}>{c.title} · {c.id.slice(0, 8)}</option>)}
          </select>
          {status === "ready" && (page > 0 || total > CHALLENGE_PICKER_PAGE_SIZE) ? (
            <div className="mt-2 flex items-center justify-between">
              <Button disabled={!page} onClick={() => setPage(page - 1)}>Previous</Button>
              <span>Page {page + 1}</span>
              <Button disabled={(page + 1) * CHALLENGE_PICKER_PAGE_SIZE >= total}
                onClick={() => setPage(page + 1)}>Next</Button>
            </div>
          ) : null}
        </>}
      {status === "saved" ? <p role="status" className="mt-3 text-emerald-300">Finding saved.</p> : null}
      {status === "uncertain" ? <p role="alert" className="mt-3 text-amber-300">Save could not be confirmed. Check the challenge before trying again.</p> : null}
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button onClick={onClose} disabled={status === "saving"}>Close</Button>
        {status === "saved" || status === "uncertain" ?
          <Button variant="primary" onClick={() => onOpen(selected)}>Open findings</Button> :
          <Button variant="primary" onClick={() => void save()} disabled={!selected || status !== "ready"}>
            {status === "saving" ? "Saving…" : "Save finding"}
          </Button>}
      </div>
    </dialog>, document.body
  );
}
