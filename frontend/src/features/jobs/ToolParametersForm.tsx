import { useEffect, useState } from "react";
import { ChevronDown, ChevronUp, RotateCcw, SlidersHorizontal } from "lucide-react";
import { Badge, Button, Input } from "../../components/ui/Primitives";
import {
  OBJDUMP_MODES,
  READELF_SECTIONS,
  STRINGS_ENCODING_OPTIONS,
  STRINGS_OFFSET_RADIX_OPTIONS,
  TSHARK_MODE_OPTIONS,
  countModifiedAdvancedParams,
  isToolDraftModified,
  toolHasAdvancedParams,
  type AllowlistedToolId,
  type ObjdumpMode,
  type ReadelfSection,
  type StringsEncoding,
  type StringsOffsetRadix,
  type ToolParamFieldErrors,
  type ToolParamsDraftMap,
  type TsharkMode,
} from "./toolParamsState";

export function ToolParametersForm({
  toolId,
  drafts,
  fieldErrors,
  disabled = false,
  idPrefix = "tool-param",
  onChangeDrafts,
  onResetToolDraft,
}: {
  toolId: AllowlistedToolId;
  drafts: ToolParamsDraftMap;
  fieldErrors: ToolParamFieldErrors;
  disabled?: boolean;
  idPrefix?: string;
  onChangeDrafts: (updater: (prev: ToolParamsDraftMap) => ToolParamsDraftMap) => void;
  onResetToolDraft: (toolId: AllowlistedToolId) => void;
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const hasAdvanced = toolHasAdvancedParams(toolId);
  const activeAdvancedCount = countModifiedAdvancedParams(toolId, drafts);
  const modified = isToolDraftModified(toolId, drafts);
  const hasAdvancedError = Boolean(
    fieldErrors.encoding ||
      fieldErrors.offset_radix ||
      fieldErrors.numeric ||
      fieldErrors.search_all ||
      fieldErrors.wide ||
      fieldErrors.intel_syntax ||
      fieldErrors.extra,
  );

  useEffect(() => {
    if (activeAdvancedCount > 0 || hasAdvancedError) {
      setAdvancedOpen(true);
    }
  }, [activeAdvancedCount, hasAdvancedError, toolId]);

  const showAdvancedSection = hasAdvanced && (advancedOpen || hasAdvancedError);

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1 font-medium text-slate-300">
            <SlidersHorizontal className="h-3.5 w-3.5 text-cyan-400" />
            Allowlisted Parameters ({toolId})
          </span>
          <span>&middot;</span>
          <span>Validated server-side (`shell=False`)</span>
        </div>

        <div className="flex items-center gap-1.5">
          {hasAdvanced ? (
            <button
              type="button"
              disabled={disabled}
              aria-expanded={showAdvancedSection}
              onClick={() => setAdvancedOpen((prev) => !prev)}
              className="inline-flex items-center gap-1 rounded border border-slate-700/80 bg-[#121A26] px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-400/50 disabled:opacity-50"
            >
              <span>Advanced Options</span>
              {activeAdvancedCount > 0 ? (
                <Badge tone="cyan" className="px-1.5 py-0 text-[10px]">
                  {activeAdvancedCount} active
                </Badge>
              ) : null}
              {showAdvancedSection ? (
                <ChevronUp className="h-3 w-3 text-slate-400" />
              ) : (
                <ChevronDown className="h-3 w-3 text-slate-400" />
              )}
            </button>
          ) : null}

          {modified ? (
            <Button
              type="button"
              variant="ghost"
              disabled={disabled}
              onClick={() => onResetToolDraft(toolId)}
              className="px-2 py-1 text-[11px]"
              title="Restore default allowlisted parameter values"
            >
              <RotateCcw className="h-3 w-3" />
              Reset Defaults
            </Button>
          ) : null}
        </div>
      </div>

      {/* Tool-specific typed parameter controls */}
      {toolId === "file" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label
            htmlFor={`${idPrefix}-file-brief`}
            className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
          >
            <input
              id={`${idPrefix}-file-brief`}
              type="checkbox"
              checked={drafts.file.brief}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  file: { ...prev.file, brief: e.target.checked },
                }))
              }
              className="mt-0.5 accent-cyan-400"
            />
            <div>
              <div className="font-medium text-slate-200">
                Brief output (<code className="font-mono text-cyan-300">-b</code>)
                <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
              </div>
              <div className="text-[11px] text-slate-400">
                Omit target filename prefix in libmagic output.
              </div>
            </div>
          </label>

          <label
            htmlFor={`${idPrefix}-file-mime`}
            className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
          >
            <input
              id={`${idPrefix}-file-mime`}
              type="checkbox"
              checked={drafts.file.mime}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  file: { ...prev.file, mime: e.target.checked },
                }))
              }
              className="mt-0.5 accent-cyan-400"
            />
            <div>
              <div className="font-medium text-slate-200">
                MIME type &amp; charset (<code className="font-mono text-cyan-300">--mime</code>)
                <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
              </div>
              <div className="text-[11px] text-slate-400">
                Output MIME media type and encoding strings instead of prose description.
              </div>
            </div>
          </label>
        </div>
      ) : null}

      {toolId === "strings" ? (
        <div className="space-y-2">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div>
              <label
                htmlFor={`${idPrefix}-strings-minlen`}
                className="mb-1 block text-[11px] font-medium text-slate-300"
              >
                Minimum Length (<code className="font-mono text-cyan-300">-n</code>)
                <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                  3..64, default: 4
                </span>
              </label>
              <Input
                id={`${idPrefix}-strings-minlen`}
                aria-label="Minimum string length"
                type="number"
                min={3}
                max={64}
                step={1}
                value={drafts.strings.minLenInput}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    strings: { ...prev.strings, minLenInput: e.target.value },
                  }))
                }
                className="py-1 text-xs font-mono"
              />
              <p className="mt-0.5 text-[10px] text-slate-500">
                Minimum consecutive printable characters per match.
              </p>
              {fieldErrors.min_len ? (
                <p role="alert" className="mt-0.5 text-[11px] text-rose-300">
                  {fieldErrors.min_len}
                </p>
              ) : null}
            </div>

            {showAdvancedSection ? (
              <>
                <div>
                  <label
                    htmlFor={`${idPrefix}-strings-encoding`}
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    Encoding (<code className="font-mono text-cyan-300">-e</code>)
                    <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                      default: s
                    </span>
                  </label>
                  <select
                    id={`${idPrefix}-strings-encoding`}
                    aria-label="Strings character encoding"
                    value={drafts.strings.encoding}
                    disabled={disabled}
                    onChange={(e) =>
                      onChangeDrafts((prev) => ({
                        ...prev,
                        strings: {
                          ...prev.strings,
                          encoding: e.target.value as StringsEncoding,
                        },
                      }))
                    }
                    className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    {STRINGS_ENCODING_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.value} — {opt.label}
                      </option>
                    ))}
                  </select>
                  <p className="mt-0.5 text-[10px] text-slate-500">
                    Scan for ASCII, 8-bit, UTF-16LE/BE, or UTF-32LE/BE strings.
                  </p>
                  {fieldErrors.encoding ? (
                    <p role="alert" className="mt-0.5 text-[11px] text-rose-300">
                      {fieldErrors.encoding}
                    </p>
                  ) : null}
                </div>

                <div>
                  <label
                    htmlFor={`${idPrefix}-strings-radix`}
                    className="mb-1 block text-[11px] font-medium text-slate-300"
                  >
                    Offset Format (<code className="font-mono text-cyan-300">-t</code>)
                    <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                      default: x
                    </span>
                  </label>
                  <select
                    id={`${idPrefix}-strings-radix`}
                    aria-label="Strings offset radix"
                    value={drafts.strings.offsetRadix}
                    disabled={disabled}
                    onChange={(e) =>
                      onChangeDrafts((prev) => ({
                        ...prev,
                        strings: {
                          ...prev.strings,
                          offsetRadix: e.target.value as StringsOffsetRadix,
                        },
                      }))
                    }
                    className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    {STRINGS_OFFSET_RADIX_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.value} — {opt.label}
                      </option>
                    ))}
                  </select>
                  <p className="mt-0.5 text-[10px] text-slate-500">
                    Prefix matches with hex, decimal, octal, or no byte offset.
                  </p>
                  {fieldErrors.offset_radix ? (
                    <p role="alert" className="mt-0.5 text-[11px] text-rose-300">
                      {fieldErrors.offset_radix}
                    </p>
                  ) : null}
                </div>
              </>
            ) : null}
          </div>
        </div>
      ) : null}

      {toolId === "exiftool" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label
            htmlFor={`${idPrefix}-exiftool-json`}
            className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
          >
            <input
              id={`${idPrefix}-exiftool-json`}
              type="checkbox"
              checked={drafts.exiftool.jsonOutput}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  exiftool: { ...prev.exiftool, jsonOutput: e.target.checked },
                }))
              }
              className="mt-0.5 accent-cyan-400"
            />
            <div>
              <div className="font-medium text-slate-200">
                Structured JSON output (<code className="font-mono text-cyan-300">-j</code>)
                <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
              </div>
              <div className="text-[11px] text-slate-400">
                Emit allowlist-sanitized JSON metadata instead of grouped <code>-G -a -s</code> text.
              </div>
            </div>
          </label>

          {showAdvancedSection ? (
            <label
              htmlFor={`${idPrefix}-exiftool-numeric`}
              className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
            >
              <input
                id={`${idPrefix}-exiftool-numeric`}
                type="checkbox"
                checked={drafts.exiftool.numeric}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    exiftool: { ...prev.exiftool, numeric: e.target.checked },
                  }))
                }
                className="mt-0.5 accent-cyan-400"
              />
              <div>
                <div className="font-medium text-slate-200">
                  Raw numeric tag values (<code className="font-mono text-cyan-300">-n</code>)
                  <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
                </div>
                <div className="text-[11px] text-slate-400">
                  Disable print-conversion (e.g., exact decimal GPS coordinates and raw enum codes).
                </div>
              </div>
            </label>
          ) : null}
        </div>
      ) : null}

      {toolId === "binwalk" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label
            htmlFor={`${idPrefix}-binwalk-verbose`}
            className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
          >
            <input
              id={`${idPrefix}-binwalk-verbose`}
              type="checkbox"
              checked={drafts.binwalk.verbose}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  binwalk: { ...prev.binwalk, verbose: e.target.checked },
                }))
              }
              className="mt-0.5 accent-cyan-400"
            />
            <div>
              <div className="font-medium text-slate-200">
                Verbose scan details (<code className="font-mono text-cyan-300">-v</code>)
                <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
              </div>
              <div className="text-[11px] text-slate-400">
                Include extended target and signature details (read-only scan; never invokes -e).
              </div>
            </div>
          </label>

          {showAdvancedSection ? (
            <label
              htmlFor={`${idPrefix}-binwalk-searchall`}
              className="flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs"
            >
              <input
                id={`${idPrefix}-binwalk-searchall`}
                type="checkbox"
                checked={drafts.binwalk.searchAll}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    binwalk: { ...prev.binwalk, searchAll: e.target.checked },
                  }))
                }
                className="mt-0.5 accent-cyan-400"
              />
              <div>
                <div className="font-medium text-slate-200">
                  Search all offsets (<code className="font-mono text-cyan-300">-a</code>)
                  <span className="ml-1.5 text-[10px] text-slate-500">default: false</span>
                </div>
                <div className="text-[11px] text-slate-400">
                  Scan every byte offset for overlapping or secondary embedded signatures.
                </div>
              </div>
            </label>
          ) : null}
        </div>
      ) : null}

      {toolId === "tshark" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`${idPrefix}-tshark-mode`}
              className="mb-1 block text-[11px] font-medium text-slate-300"
            >
              Inspection Preset
              <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                default: summary
              </span>
            </label>
            <select
              id={`${idPrefix}-tshark-mode`}
              aria-label="TShark mode"
              value={drafts.tshark.mode}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  tshark: { ...prev.tshark, mode: e.target.value as TsharkMode },
                }))
              }
              className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
            >
              {TSHARK_MODE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label} ({opt.cliHint})
                </option>
              ))}
            </select>
            <p className="mt-0.5 text-[10px] text-slate-500">
              Offline packet dissection with network name resolution disabled (<code>-n</code>).
            </p>
            {fieldErrors.mode ? (
              <p role="alert" className="mt-0.5 text-[11px] text-rose-300">
                {fieldErrors.mode}
              </p>
            ) : null}
          </div>

          <div>
            <label
              htmlFor={`${idPrefix}-tshark-maxpkts`}
              className="mb-1 block text-[11px] font-medium text-slate-300"
            >
              Packet Cap (<code className="font-mono text-cyan-300">-c</code>)
              <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                1..5000, default: 500
              </span>
            </label>
            <Input
              id={`${idPrefix}-tshark-maxpkts`}
              aria-label="TShark max packets"
              type="number"
              min={1}
              max={5000}
              step={1}
              value={drafts.tshark.maxPacketsInput}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  tshark: { ...prev.tshark, maxPacketsInput: e.target.value },
                }))
              }
              className="py-1 text-xs font-mono"
            />
            <p className="mt-0.5 text-[10px] text-slate-500">
              Maximum packets inspected per run (1 to 5000).
            </p>
            {fieldErrors.max_packets ? (
              <p role="alert" className="mt-0.5 text-[11px] text-rose-300">
                {fieldErrors.max_packets}
              </p>
            ) : null}
          </div>
        </div>
      ) : null}

      {toolId === "readelf" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor={`${idPrefix}-readelf-section`} className="mb-1 block text-[11px] font-medium text-slate-300">
              ELF Section
            </label>
            <select
              id={`${idPrefix}-readelf-section`}
              value={drafts.readelf.section}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  readelf: { ...prev.readelf, section: e.target.value as ReadelfSection },
                }))
              }
              className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
            >
              {READELF_SECTIONS.map((sec) => (
                <option key={sec} value={sec}>{sec}</option>
              ))}
            </select>
          </div>
          {showAdvancedSection ? (
            <label htmlFor={`${idPrefix}-readelf-wide`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
              <input
                id={`${idPrefix}-readelf-wide`}
                type="checkbox"
                checked={drafts.readelf.wide}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    readelf: { ...prev.readelf, wide: e.target.checked },
                  }))
                }
                className="accent-cyan-400"
              />
              <span>Wide output (-W)</span>
            </label>
          ) : null}
        </div>
      ) : null}

      {toolId === "objdump" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor={`${idPrefix}-objdump-mode`} className="mb-1 block text-[11px] font-medium text-slate-300">
              Objdump Mode
            </label>
            <select
              id={`${idPrefix}-objdump-mode`}
              value={drafts.objdump.mode}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  objdump: { ...prev.objdump, mode: e.target.value as ObjdumpMode },
                }))
              }
              className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
            >
              {OBJDUMP_MODES.map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          </div>
          {showAdvancedSection ? (
            <label htmlFor={`${idPrefix}-objdump-intel`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
              <input
                id={`${idPrefix}-objdump-intel`}
                type="checkbox"
                checked={drafts.objdump.intelSyntax}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    objdump: { ...prev.objdump, intelSyntax: e.target.checked },
                  }))
                }
                className="accent-cyan-400"
              />
              <span>Intel syntax (-M intel)</span>
            </label>
          ) : null}
        </div>
      ) : null}

      {toolId === "pdfid" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label htmlFor={`${idPrefix}-pdfid-all`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
            <input
              id={`${idPrefix}-pdfid-all`}
              type="checkbox"
              checked={drafts.pdfid.allNames}
              disabled={disabled}
              onChange={(e) =>
                onChangeDrafts((prev) => ({
                  ...prev,
                  pdfid: { ...prev.pdfid, allNames: e.target.checked },
                }))
              }
              className="accent-cyan-400"
            />
            <span>All PDF names (-a)</span>
          </label>
          {showAdvancedSection ? (
            <label htmlFor={`${idPrefix}-pdfid-extra`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
              <input
                id={`${idPrefix}-pdfid-extra`}
                type="checkbox"
                checked={drafts.pdfid.extra}
                disabled={disabled}
                onChange={(e) =>
                  onChangeDrafts((prev) => ({
                    ...prev,
                    pdfid: { ...prev.pdfid, extra: e.target.checked },
                  }))
                }
                className="accent-cyan-400"
              />
              <span>Extra metadata (-e)</span>
            </label>
          ) : null}
        </div>
      ) : null}

      {toolId === "sevenz" ? (
        <label htmlFor={`${idPrefix}-sevenz-tech`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
          <input
            id={`${idPrefix}-sevenz-tech`}
            type="checkbox"
            checked={drafts.sevenz.technical}
            disabled={disabled}
            onChange={(e) =>
              onChangeDrafts((prev) => ({
                ...prev,
                sevenz: { technical: e.target.checked },
              }))
            }
            className="accent-cyan-400"
          />
          <span>Technical listing (-slt, list-only)</span>
        </label>
      ) : null}

      {toolId === "steghide_info" ? (
        <div
          id={`${idPrefix}-steghide-info-note`}
          className="rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs text-slate-400"
        >
          Read-only steganography header probe (<code className="font-mono text-slate-300">steghide info -p &quot;&quot;</code>). No configurable flags.
        </div>
      ) : null}

      {toolId === "upx_info" ? (
        <label htmlFor={`${idPrefix}-upx-integrity`} className="flex cursor-pointer items-center gap-2 rounded border border-slate-800 bg-[#121A26]/70 p-2 text-xs">
          <input
            id={`${idPrefix}-upx-integrity`}
            type="checkbox"
            checked={drafts.upx_info.testIntegrity}
            disabled={disabled}
            onChange={(e) =>
              onChangeDrafts((prev) => ({
                ...prev,
                upx_info: { testIntegrity: e.target.checked },
              }))
            }
            className="accent-cyan-400"
          />
          <span>Verify integrity (-t instead of -l)</span>
        </label>
      ) : null}
    </div>
  );
}
