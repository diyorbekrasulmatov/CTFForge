import { useEffect, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Archive,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileCode2,
  FileSearch,
  Layers,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Terminal,
} from "lucide-react";
import type { AnalysisRun, ChallengeFile } from "../../types/api";
import { Badge, Button, EmptyState, Input, RaisedPanel } from "../../components/ui/Primitives";
import {
  DEFAULT_STRING_ENTRIES_RENDER,
  deriveCompleteAnalysisView,
} from "./analysisPanelState";

function CollapsibleSection({
  title,
  icon,
  badge,
  defaultOpen = true,
  children,
}: {
  title: string;
  icon: ReactNode;
  badge?: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <RaisedPanel className="overflow-hidden">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between gap-2 bg-[#121A26] px-3.5 py-2.5 text-left text-xs font-semibold text-slate-200 hover:bg-[#172130]"
      >
        <div className="flex flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
          )}
          {icon}
          <span>{title}</span>
          {badge}
        </div>
      </button>
      {open ? <div className="border-t border-slate-800/80 p-3.5">{children}</div> : null}
    </RaisedPanel>
  );
}

export function AnalysisPanel({
  run,
  challengeId,
  selectedFile,
  loading,
  error = null,
  readOnlyArchived = false,
  onRerun,
}: {
  run: AnalysisRun | null;
  challengeId: string;
  selectedFile: ChallengeFile | null;
  loading: boolean;
  error?: string | null;
  readOnlyArchived?: boolean;
  onRerun: () => void;
}) {
  const [stringFilter, setStringFilter] = useState("");
  const [encodingFilter, setEncodingFilter] = useState<"all" | "ascii" | "utf-16le">("all");
  const [showAllStrings, setShowAllStrings] = useState(false);

  useEffect(() => {
    setStringFilter("");
    setEncodingFilter("all");
    setShowAllStrings(false);
  }, [challengeId, selectedFile?.id]);

  if (!selectedFile) {
    return (
      <EmptyState
        icon={<FileCode2 className="h-5 w-5" />}
        title="Select a file to inspect analysis"
        description="Choose an uploaded or extracted artifact from the left Challenge Files explorer."
      />
    );
  }

  if (loading) {
    return (
      <div className="rounded-md border border-slate-800 bg-[#06090E] py-10 text-center text-xs text-slate-400">
        Running deterministic file analysis on{" "}
        <span className="font-mono text-slate-200">{selectedFile.original_filename}</span>...
      </div>
    );
  }

  if (error) {
    return (
      <div
        role="alert"
        className="space-y-3 rounded-md border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200"
      >
        <div className="flex items-center gap-2 font-semibold">
          <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
          <span>Analysis failed for {selectedFile.original_filename}</span>
        </div>
        <p className="font-mono text-[11px] text-rose-300">{error}</p>
        <div>
          <Button
            variant="secondary"
            disabled={readOnlyArchived}
            title={readOnlyArchived ? "Unarchive challenge to run or re-run analysis" : undefined}
            onClick={onRerun}
            className="px-2.5 py-1 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry Analysis
          </Button>
        </div>
      </div>
    );
  }

  const view = deriveCompleteAnalysisView(run, challengeId, selectedFile);

  if (!view) {
    return (
      <EmptyState
        icon={<Sparkles className="h-5 w-5" />}
        title="No analysis run available"
        description={`Trigger deterministic file analysis on "${selectedFile.original_filename}" to inspect magic headers, entropy, IOCs, metadata, embedded payloads, archive safety, and category recommendations.`}
        action={
          <Button
            variant="primary"
            disabled={readOnlyArchived}
            title={readOnlyArchived ? "Unarchive challenge to run or re-run analysis" : undefined}
            onClick={onRerun}
          >
            Analyze File
          </Button>
        }
      />
    );
  }

  const { identification, entropy, notables, suggestions, stringsAndIocs, metadata, embedded, archive } =
    view;

  const filteredStrings = stringsAndIocs.entries.filter((entry) => {
    if (encodingFilter !== "all" && entry.encoding !== encodingFilter) {
      return false;
    }
    if (!stringFilter.trim()) {
      return true;
    }
    return entry.value.toLowerCase().includes(stringFilter.trim().toLowerCase());
  });
  const stringSliceLimit = showAllStrings
    ? filteredStrings.length
    : DEFAULT_STRING_ENTRIES_RENDER;
  const visibleStrings = filteredStrings.slice(0, stringSliceLimit);

  const nonEmptyIocCategories = stringsAndIocs.iocCategories.filter((c) => c.totalCount > 0);
  const hasMetadataItems =
    Boolean(metadata.pillowWarning) ||
    Boolean(metadata.pillowSummary) ||
    metadata.exiftoolRows.length > 0 ||
    Boolean(metadata.binwalkSummary);
  const hasEmbeddedItems = Boolean(embedded.trailingData) || embedded.signatures.length > 0;

  return (
    <div className="space-y-4">
      {/* Attribution & Status Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#06090E] px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs font-semibold text-slate-100">{view.fileName}</span>
          <Badge tone="cyan">{identification.detectedKind.toUpperCase()}</Badge>
          {identification.extensionMismatch ? (
            <Badge tone="danger">EXTENSION MISMATCH</Badge>
          ) : null}
          <Badge tone={entropy.highEntropy ? "warn" : "neutral"}>
            Entropy: {entropy.overall ?? 0} bits/byte
          </Badge>
          <Badge tone={view.notableCount > 0 ? "warn" : "success"}>
            {view.notableCount} notable
          </Badge>
          {stringsAndIocs.vaultedFlagCandidateCount > 0 ? (
            <Badge tone="warn">
              {stringsAndIocs.vaultedFlagCandidateCount} vaulted flag candidate(s)
            </Badge>
          ) : null}
        </div>
        <Button
          variant="secondary"
          disabled={readOnlyArchived}
          title={readOnlyArchived ? "Unarchive challenge to run or re-run analysis" : undefined}
          onClick={onRerun}
          className="px-2.5 py-1 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Re-analyze
        </Button>
      </div>

      {/* Prominent Extension/Magic Mismatch Warning */}
      {identification.extensionMismatch && identification.mismatchReason ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <div className="font-semibold">Extension / Magic Signature Mismatch</div>
            <div className="mt-0.5 text-rose-200/90">{identification.mismatchReason}</div>
          </div>
        </div>
      ) : null}

      {/* Notable Indicators */}
      {notables.length > 0 ? (
        <div className="space-y-1.5">
          {notables.map((n, idx) => (
            <div
              key={`${n.id}-${idx}`}
              className={`flex items-center gap-2 rounded-md border px-3 py-2 text-xs ${
                n.severity === "warning"
                  ? "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  : n.severity === "notable"
                    ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                    : "border-cyan-500/30 bg-cyan-500/10 text-cyan-200"
              }`}
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span className="break-words">{n.message}</span>
            </div>
          ))}
        </div>
      ) : null}

      {/* A. File Identification & Hashes */}
      <CollapsibleSection
        title="File Identification & Cryptographic Hashes"
        icon={<FileSearch className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          identification.libmagicMime ? (
            <Badge tone="neutral">{identification.libmagicMime}</Badge>
          ) : null
        }
        defaultOpen={true}
      >
        <div className="grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
          <div className="space-y-1.5 rounded border border-slate-800 bg-[#06090E] p-2.5">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Detected Kind</span>
              <span className="font-mono text-cyan-300">{identification.detectedKind}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">MIME Type</span>
              <span className="font-mono text-slate-200">
                {identification.libmagicMime ?? "unavailable"}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Extension</span>
              <span className="font-mono text-slate-200">{identification.extension}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">Size</span>
              <span className="font-mono text-slate-200">
                {identification.sizeBytes !== null ? `${identification.sizeBytes} bytes` : "unknown"}
              </span>
            </div>
            {identification.libmagicDescription ? (
              <div className="border-t border-slate-800/70 pt-1.5">
                <div className="text-[11px] text-slate-400">Signature Description</div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-slate-200">
                  {identification.libmagicDescription}
                </div>
              </div>
            ) : null}
          </div>

          <div className="space-y-1.5 rounded border border-slate-800 bg-[#06090E] p-2.5 font-mono text-[11px]">
            <div>
              <span className="text-slate-400">SHA256: </span>
              <span className="break-all text-slate-200">{identification.sha256 ?? "—"}</span>
            </div>
            <div>
              <span className="text-slate-400">SHA1:   </span>
              <span className="break-all text-slate-200">{identification.sha1 ?? "—"}</span>
            </div>
            <div>
              <span className="text-slate-400">MD5:    </span>
              <span className="break-all text-slate-200">{identification.md5 ?? "—"}</span>
            </div>
          </div>
        </div>
      </CollapsibleSection>

      {/* Deterministic Category Suggestions */}
      {suggestions.length > 0 ? (
        <CollapsibleSection
          title="Deterministic Category Suggestions"
          icon={<Sparkles className="h-3.5 w-3.5 text-cyan-400" />}
          badge={<Badge tone="cyan">{suggestions.length}</Badge>}
          defaultOpen={true}
        >
          <div className="space-y-2">
            {suggestions.map((sug) => (
              <div
                key={sug.category}
                className="rounded border border-slate-800 bg-[#06090E] p-2.5 text-xs"
              >
                <div className="flex items-center justify-between">
                  <Badge tone="cyan">{sug.category}</Badge>
                  <span className="font-mono text-[11px] text-slate-400">score: {sug.score}</span>
                </div>
                {sug.reasons.length > 0 ? (
                  <ul className="mt-1.5 list-disc pl-4 text-slate-300">
                    {sug.reasons.map((r, i) => (
                      <li key={i} className="break-words">
                        {r}
                      </li>
                    ))}
                  </ul>
                ) : null}
                {sug.nextSteps.length > 0 ? (
                  <div className="mt-1.5 font-mono text-[11px] text-cyan-300">
                    Next: {sug.nextSteps.join(" • ")}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        </CollapsibleSection>
      ) : null}

      {/* B. Shannon Entropy & Block Distribution */}
      <CollapsibleSection
        title="Shannon Entropy & Block Distribution"
        icon={<Cpu className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          <Badge tone={entropy.highEntropy ? "warn" : "neutral"}>
            {entropy.overall ?? 0} / 8.0 bits
          </Badge>
        }
        defaultOpen={true}
      >
        <div className="space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
            <span>
              Overall:{" "}
              <strong className="font-mono text-slate-100">
                {entropy.overall !== null ? `${entropy.overall} bits/byte` : "unavailable"}
              </strong>
              {entropy.highEntropy ? " (HIGH)" : ""}
            </span>
            {entropy.blockSize !== null ? (
              <span className="font-mono text-slate-400">Block size: {entropy.blockSize} B</span>
            ) : null}
            {entropy.minBlockEntropy !== null && entropy.maxBlockEntropy !== null ? (
              <span className="font-mono text-slate-400">
                Block range: {entropy.minBlockEntropy} – {entropy.maxBlockEntropy}
              </span>
            ) : null}
          </div>
          {entropy.analyzerAssessment ? (
            <p className="text-[11px] text-slate-400">{entropy.analyzerAssessment}</p>
          ) : null}
          {entropy.blocks.length > 0 ? (
            <div className="flex h-16 items-end gap-0.5 rounded border border-slate-800 bg-[#06090E] p-2">
              {entropy.blocks.map((blk) => {
                const pct = Math.max(4, Math.min(100, (blk.entropy / 8.0) * 100));
                const color = blk.entropy >= 7.2 ? "bg-amber-400" : "bg-cyan-400/80";
                return (
                  <div
                    key={blk.index}
                    title={`block #${blk.index} (${blk.offsetHex}${blk.size !== null ? `, ${blk.size} B` : ""}): ${blk.entropy} bits/byte`}
                    style={{ height: `${pct}%` }}
                    className={`flex-1 rounded-t-xs ${color}`}
                  />
                );
              })}
            </div>
          ) : (
            <p className="text-[11px] italic text-slate-500">No block entropy samples recorded.</p>
          )}
        </div>
      </CollapsibleSection>

      {/* C1. Indicators of Compromise (IOCs) */}
      <CollapsibleSection
        title="Indicators of Compromise (IOCs)"
        icon={<ShieldAlert className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          <Badge tone={stringsAndIocs.totalIocCount > 0 ? "warn" : "neutral"}>
            {stringsAndIocs.totalIocCount} match(es)
          </Badge>
        }
        defaultOpen={stringsAndIocs.totalIocCount > 0 || stringsAndIocs.iocsTruncated}
      >
        <div className="space-y-2.5 text-xs">
          {stringsAndIocs.iocsTruncated ? (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
              IOC extraction safety cap applied: {stringsAndIocs.iocsTruncationDetails.join("; ")}.
            </div>
          ) : null}
          {nonEmptyIocCategories.length === 0 ? (
            <p className="text-[11px] italic text-slate-500">
              No URLs, IPv4 addresses, emails, JWTs, PEM headers, embedded paths, or candidate tokens detected.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              {nonEmptyIocCategories.map((cat) => (
                <div
                  key={cat.key}
                  className="rounded border border-slate-800 bg-[#06090E] p-2.5"
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-200">{cat.label}</span>
                    <Badge tone={cat.isFlagCategory ? "warn" : "cyan"}>{cat.totalCount}</Badge>
                  </div>
                  <div className="max-h-32 space-y-1 overflow-auto font-mono text-[11px]">
                    {cat.items.map((item, idx) => (
                      <div
                        key={idx}
                        className="break-all rounded bg-[#0D131C] px-2 py-0.5 text-slate-200"
                      >
                        {item.text}
                      </div>
                    ))}
                  </div>
                  {cat.omittedInUiCount > 0 ? (
                    <div className="mt-1 text-[10px] text-amber-300">
                      + {cat.omittedInUiCount} additional item(s) omitted in UI view
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </CollapsibleSection>

      {/* D. Metadata & Tool Headers */}
      <CollapsibleSection
        title="Metadata & Tool Headers (Pillow / ExifTool / Binwalk)"
        icon={<Layers className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          metadata.pillowWarning ? (
            <Badge tone="danger">WARNING</Badge>
          ) : hasMetadataItems ? (
            <Badge tone="cyan">AVAILABLE</Badge>
          ) : (
            <Badge tone="neutral">EMPTY</Badge>
          )
        }
        defaultOpen={hasMetadataItems}
      >
        <div className="space-y-3 text-xs">
          {metadata.pillowWarning ? (
            <div
              role="alert"
              className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-2 text-rose-200"
            >
              <strong>Pillow Safety Warning:</strong> {metadata.pillowWarning}
            </div>
          ) : null}

          {metadata.pillowSummary ? (
            <div className="space-y-2 rounded border border-slate-800 bg-[#06090E] p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">Pillow Image Header</span>
                <span className="font-mono text-[11px] text-cyan-300">
                  {metadata.pillowSummary.format ?? "?"} • {metadata.pillowSummary.mode ?? "?"} •{" "}
                  {metadata.pillowSummary.width ?? "?"}×{metadata.pillowSummary.height ?? "?"} px •{" "}
                  {metadata.pillowSummary.frames ?? 1} frame(s)
                </span>
              </div>
              {metadata.pillowSummary.infoRows.length > 0 ? (
                <div className="max-h-40 space-y-1 overflow-auto font-mono text-[11px]">
                  {metadata.pillowSummary.infoRows.map((row, idx) => (
                    <div
                      key={idx}
                      className="flex flex-col gap-0.5 border-b border-slate-800/60 py-1 sm:flex-row sm:gap-3"
                    >
                      <span className="w-40 shrink-0 break-all text-slate-400">{row.key}</span>
                      <span
                        className={`break-all ${
                          row.redactedOrWithheld ? "text-amber-300" : "text-slate-200"
                        }`}
                      >
                        {row.value}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-[11px] text-slate-500">No ancillary Pillow text chunks.</div>
              )}
              {metadata.pillowSummary.omittedInfoCount > 0 ? (
                <div className="text-[10px] text-amber-300">
                  + {metadata.pillowSummary.omittedInfoCount} additional Pillow field(s) omitted in UI
                </div>
              ) : null}
            </div>
          ) : null}

          {metadata.exiftoolRows.length > 0 ? (
            <div className="space-y-1.5 rounded border border-slate-800 bg-[#06090E] p-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">
                  ExifTool Allowlisted Metadata ({metadata.exiftoolRows.length})
                </span>
                <span className="text-[10px] text-slate-400">
                  Non-allowlisted keys &amp; flags scrubbed server-side
                </span>
              </div>
              <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px]">
                {metadata.exiftoolRows.map((row, idx) => (
                  <div
                    key={idx}
                    className="flex flex-col gap-0.5 border-b border-slate-800/60 py-1 sm:flex-row sm:gap-3"
                  >
                    <span className="w-48 shrink-0 break-all text-slate-400">{row.key}</span>
                    <span
                      className={`break-all ${
                        row.redactedOrWithheld ? "text-amber-300" : "text-slate-200"
                      }`}
                    >
                      {row.value}
                    </span>
                  </div>
                ))}
              </div>
              {metadata.omittedExiftoolCount > 0 ? (
                <div className="text-[10px] text-amber-300">
                  + {metadata.omittedExiftoolCount} additional ExifTool field(s) omitted in UI
                </div>
              ) : null}
            </div>
          ) : null}

          {metadata.binwalkSummary ? (
            <div className="space-y-1 rounded border border-slate-800 bg-[#06090E] p-2.5">
              <div className="font-semibold text-slate-200">Binwalk Signature Scan Summary</div>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-slate-300">
                {metadata.binwalkSummary.text}
              </pre>
            </div>
          ) : null}

          {!hasMetadataItems ? (
            <p className="text-[11px] italic text-slate-500">
              No structured Pillow, ExifTool, or Binwalk metadata recorded for this artifact.
            </p>
          ) : null}
        </div>
      </CollapsibleSection>

      {/* E. Embedded Payloads & Trailing EOF Data */}
      <CollapsibleSection
        title="Embedded Signatures & Trailing EOF Data"
        icon={<Layers className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          hasEmbeddedItems ? (
            <Badge tone="warn">
              {embedded.signatures.length + (embedded.trailingData ? 1 : 0)} finding(s)
            </Badge>
          ) : (
            <Badge tone="neutral">NONE</Badge>
          )
        }
        defaultOpen={hasEmbeddedItems}
      >
        <div className="space-y-2.5 text-xs">
          {embedded.trailingData ? (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 p-2.5 text-amber-200">
              <div className="font-semibold">
                Trailing Data Detected Past {embedded.trailingData.format} EOF
              </div>
              <div className="mt-1 font-mono text-[11px]">
                EOF Offset: {embedded.trailingData.eofOffsetHex} (
                {embedded.trailingData.eofOffset} B) • Appended Bytes:{" "}
                {embedded.trailingData.trailingBytes} B
              </div>
            </div>
          ) : null}

          {embedded.signatures.length > 0 ? (
            <div className="rounded border border-slate-800 bg-[#06090E] p-2">
              <div className="mb-1.5 text-[11px] font-semibold text-slate-300">
                Non-Zero Offset Magic Signatures ({embedded.signatures.length})
              </div>
              <div className="max-h-40 space-y-1 overflow-auto font-mono text-[11px]">
                {embedded.signatures.map((sig, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-3 border-b border-slate-800/50 py-1"
                  >
                    <span className="text-cyan-300">
                      {sig.offsetHex} ({sig.offset})
                    </span>
                    <span className="break-all text-slate-200">{sig.signature}</span>
                  </div>
                ))}
              </div>
              {embedded.omittedSignaturesCount > 0 ? (
                <div className="mt-1 text-[10px] text-amber-300">
                  + {embedded.omittedSignaturesCount} additional signature hit(s) omitted in UI
                </div>
              ) : null}
            </div>
          ) : null}

          {!hasEmbeddedItems ? (
            <p className="text-[11px] italic text-slate-500">
              No embedded file headers at non-zero offsets or trailing post-EOF bytes detected.
            </p>
          ) : null}
        </div>
      </CollapsibleSection>

      {/* F. Archive Safety Inspection */}
      {archive ? (
        <CollapsibleSection
          title={`Non-Extracting Archive Safety (${archive.format})`}
          icon={<Archive className="h-3.5 w-3.5 text-cyan-400" />}
          badge={
            <Badge
              tone={
                archive.zipBombIndicator ||
                archive.zipSlipPaths.length > 0 ||
                archive.symlinkPaths.length > 0
                  ? "danger"
                  : archive.warnings.length > 0
                    ? "warn"
                    : "cyan"
              }
            >
              {archive.totalEntryCount} member(s)
            </Badge>
          }
          defaultOpen={true}
        >
          <div className="space-y-2.5 text-xs">
            {archive.error ? (
              <div className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-200">
                Parser Notice: {archive.error}
              </div>
            ) : null}

            <div className="flex flex-wrap gap-2 text-[11px] text-slate-300">
              <Badge tone="neutral">Format: {archive.format}</Badge>
              {archive.totalUncompressedBytes !== null ? (
                <Badge tone="neutral">Uncompressed: {archive.totalUncompressedBytes} B</Badge>
              ) : null}
              {archive.totalCompressedBytes !== null ? (
                <Badge tone="neutral">Compressed: {archive.totalCompressedBytes} B</Badge>
              ) : null}
              {archive.encryptedEntries > 0 ? (
                <Badge tone="warn">Encrypted: {archive.encryptedEntries}</Badge>
              ) : null}
              {archive.nestedArchives.length > 0 ? (
                <Badge tone="violet">Nested Archives: {archive.nestedArchives.length}</Badge>
              ) : null}
              {archive.zipBombIndicator ? <Badge tone="danger">BOMB RATIO RISK</Badge> : null}
              {archive.excessiveEntries ? <Badge tone="warn">ENTRY CAP EXCEEDED</Badge> : null}
            </div>

            {archive.warnings.length > 0 ? (
              <ul className="list-disc space-y-1 rounded border border-amber-500/30 bg-amber-500/10 py-2 pr-3 pl-6 text-[11px] text-amber-200">
                {archive.warnings.map((w, i) => (
                  <li key={i} className="break-words">
                    {w}
                  </li>
                ))}
              </ul>
            ) : null}

            {archive.entries.length > 0 ? (
              <div className="max-h-48 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                {archive.entries.map((ent, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/40 py-1"
                  >
                    <span className="max-w-full break-all text-slate-200">{ent.name}</span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {ent.isTraversal ? <Badge tone="danger">ZIP-SLIP</Badge> : null}
                      {ent.isSymlink ? <Badge tone="danger">SYMLINK</Badge> : null}
                      {ent.encrypted ? <Badge tone="warn">ENCRYPTED</Badge> : null}
                      <span className="text-slate-400">
                        {ent.sizeBytes} B
                        {ent.compressedBytes !== null ? ` (${ent.compressedBytes} B comp)` : ""}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            ) : null}

            {archive.omittedEntriesCount > 0 ? (
              <div className="text-[11px] text-amber-300">
                Showing {archive.entries.length} of {archive.totalEntryCount} entries (
                {archive.omittedEntriesCount} omitted in UI).
              </div>
            ) : null}
          </div>
        </CollapsibleSection>
      ) : null}

      {/* G. Extracted Strings */}
      <CollapsibleSection
        title="Extracted Printable Strings"
        icon={<Terminal className="h-3.5 w-3.5 text-cyan-400" />}
        badge={
          <Badge tone="neutral">
            {stringsAndIocs.entries.length} previewed / {stringsAndIocs.totalExtracted} total
          </Badge>
        }
        defaultOpen={true}
      >
        <div className="space-y-2.5">
          {stringsAndIocs.scanTruncated ? (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
              Strings scan reached safety window boundary;{" "}
              {stringsAndIocs.omittedIncompleteRuns} incomplete boundary string run(s) were safely withheld.
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex rounded-md border border-slate-800 bg-[#06090E] p-0.5 text-[11px]">
              {(["all", "ascii", "utf-16le"] as const).map((enc) => (
                <button
                  key={enc}
                  type="button"
                  onClick={() => setEncodingFilter(enc)}
                  className={`rounded px-2 py-0.5 ${
                    encodingFilter === enc ? "bg-[#172130] text-cyan-300" : "text-slate-400"
                  }`}
                >
                  {enc}
                </button>
              ))}
            </div>
            <Input
              value={stringFilter}
              onChange={(e) => setStringFilter(e.target.value)}
              placeholder="Filter extracted strings..."
              className="w-60 py-1 text-xs"
            />
          </div>

          <div className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
            {visibleStrings.length === 0 ? (
              <div className="py-3 text-center italic text-slate-500">
                No extracted strings match the current filter.
              </div>
            ) : (
              visibleStrings.map((s, idx) => (
                <div key={idx} className="flex gap-3 border-b border-slate-800/30 py-0.5">
                  <span className="w-16 shrink-0 text-cyan-400/80">{s.offsetHex}</span>
                  <span className="w-16 shrink-0 text-slate-500">{s.encoding}</span>
                  <span className="break-all text-slate-200">{s.value}</span>
                </div>
              ))
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <span>
              Showing {visibleStrings.length} of {filteredStrings.length} matching previewed strings
              (analyzer extracted {stringsAndIocs.totalExtracted} total).
            </span>
            {filteredStrings.length > DEFAULT_STRING_ENTRIES_RENDER ? (
              <button
                type="button"
                onClick={() => setShowAllStrings((prev) => !prev)}
                className="text-cyan-300 underline hover:text-cyan-200"
              >
                {showAllStrings ? "Show top 100" : `Show all ${filteredStrings.length}`}
              </button>
            ) : null}
          </div>
        </div>
      </CollapsibleSection>
    </div>
  );
}
