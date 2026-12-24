/**
 * Typed frontend state, catalog metadata, and client-side validation for every
 * allowlisted CLI tool parameter defined in backend/runner/registry/tools.py.
 *
 * Security boundary: Backend validation (StrictToolParams + runner/validators.py +
 * runner/executor.py with shell=False) remains strictly authoritative.
 */

export const ALLOWLISTED_TOOL_IDS = [
  "file",
  "strings",
  "exiftool",
  "binwalk",
  "tshark",
  "readelf",
  "objdump",
  "pdfid",
  "sevenz",
  "steghide_info",
  "upx_info",
] as const;

export type AllowlistedToolId = (typeof ALLOWLISTED_TOOL_IDS)[number];

export const STRINGS_ENCODINGS = ["s", "S", "l", "b", "L", "B"] as const;
export type StringsEncoding = (typeof STRINGS_ENCODINGS)[number];

export const STRINGS_OFFSET_RADICES = ["none", "x", "d", "o"] as const;
export type StringsOffsetRadix = (typeof STRINGS_OFFSET_RADICES)[number];

export const READELF_SECTIONS = [
  "headers",
  "sections",
  "symbols",
  "dynamic",
  "relocs",
  "notes",
] as const;
export type ReadelfSection = (typeof READELF_SECTIONS)[number];

export const OBJDUMP_MODES = ["headers", "sections", "symbols", "disassemble"] as const;
export type ObjdumpMode = (typeof OBJDUMP_MODES)[number];

export const TSHARK_MODES = [
  "summary",
  "protocols",
  "conversations",
  "dns",
  "http",
  "tls",
] as const;
export type TsharkMode = (typeof TSHARK_MODES)[number];

export interface ToolSelectOption<V extends string = string> {
  value: V;
  label: string;
  cliHint: string;
}

export const STRINGS_ENCODING_OPTIONS: readonly ToolSelectOption<StringsEncoding>[] = [
  { value: "s", label: "7-bit ASCII (default)", cliHint: "-e s" },
  { value: "S", label: "8-bit ISO-8859 / single-byte", cliHint: "-e S" },
  { value: "l", label: "16-bit little-endian (UTF-16LE)", cliHint: "-e l" },
  { value: "b", label: "16-bit big-endian (UTF-16BE)", cliHint: "-e b" },
  { value: "L", label: "32-bit little-endian (UTF-32LE)", cliHint: "-e L" },
  { value: "B", label: "32-bit big-endian (UTF-32BE)", cliHint: "-e B" },
];

export const STRINGS_OFFSET_RADIX_OPTIONS: readonly ToolSelectOption<StringsOffsetRadix>[] = [
  { value: "x", label: "Hexadecimal byte offset (default)", cliHint: "-t x" },
  { value: "d", label: "Decimal byte offset", cliHint: "-t d" },
  { value: "o", label: "Octal byte offset", cliHint: "-t o" },
  { value: "none", label: "Omit byte offsets", cliHint: "no -t" },
];

export const TSHARK_MODE_OPTIONS: readonly ToolSelectOption<TsharkMode>[] = [
  { value: "summary", label: "Packet Summary (default)", cliHint: "default columns" },
  { value: "protocols", label: "Protocol Hierarchy", cliHint: "-q -z io,phs" },
  { value: "conversations", label: "IP / TCP / UDP Conversations", cliHint: "-q -z conv,*" },
  { value: "dns", label: "DNS Queries & TXT Answers", cliHint: "-Y dns -T fields" },
  { value: "http", label: "HTTP Requests & Status Codes", cliHint: "-Y http -T fields" },
  { value: "tls", label: "TLS Handshake SNI Hostnames", cliHint: "-Y tls.handshake -T fields" },
];

export interface ToolParamDescriptor {
  name: string;
  label: string;
  controlType: "checkbox" | "number" | "select";
  defaultDisplay: string;
  allowedRangeDisplay: string;
  tier: "basic" | "advanced";
  description: string;
}

export const ALLOWLISTED_TOOL_PARAM_CATALOG: Record<
  AllowlistedToolId,
  readonly ToolParamDescriptor[]
> = {
  file: [
    {
      name: "brief",
      label: "Brief output (-b)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Omit target filename prefix in libmagic output.",
    },
    {
      name: "mime",
      label: "MIME type & charset (--mime)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Emit MIME type and character encoding strings instead of prose.",
    },
  ],
  strings: [
    {
      name: "min_len",
      label: "Minimum Length (-n)",
      controlType: "number",
      defaultDisplay: "4",
      allowedRangeDisplay: "3 .. 64",
      tier: "basic",
      description: "Minimum consecutive printable characters required per string.",
    },
    {
      name: "encoding",
      label: "Character Encoding (-e)",
      controlType: "select",
      defaultDisplay: "s (7-bit ASCII)",
      allowedRangeDisplay: "s | S | l | b | L | B",
      tier: "advanced",
      description: "Select 7-bit, 8-bit, UTF-16LE/BE, or UTF-32LE/BE string scanning.",
    },
    {
      name: "offset_radix",
      label: "Offset Format (-t)",
      controlType: "select",
      defaultDisplay: "x (hex)",
      allowedRangeDisplay: "none | x | d | o",
      tier: "advanced",
      description: "Prefix each extracted string with hex, decimal, octal, or no file offset.",
    },
  ],
  exiftool: [
    {
      name: "json_output",
      label: "Structured JSON (-j)",
      controlType: "checkbox",
      defaultDisplay: "false (-G -a -s table)",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Emit allowlist-sanitized JSON metadata instead of grouped text lines.",
    },
    {
      name: "numeric",
      label: "Raw Numeric Values (-n)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "advanced",
      description: "Disable human print-conversion (e.g., raw decimal GPS coordinates and enums).",
    },
  ],
  binwalk: [
    {
      name: "verbose",
      label: "Verbose Scan (-v)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Include detailed signature and target metadata (read-only scan; never -e).",
    },
    {
      name: "search_all",
      label: "Search All Offsets (-a)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "advanced",
      description: "Scan all byte offsets for overlapping or secondary signatures.",
    },
  ],
  tshark: [
    {
      name: "mode",
      label: "Inspection Preset",
      controlType: "select",
      defaultDisplay: "summary",
      allowedRangeDisplay: "summary | protocols | conversations | dns | http | tls",
      tier: "basic",
      description: "Fixed offline packet dissection preset (name resolution disabled).",
    },
    {
      name: "max_packets",
      label: "Packet Cap (-c)",
      controlType: "number",
      defaultDisplay: "500",
      allowedRangeDisplay: "1 .. 5000",
      tier: "basic",
      description: "Maximum packets inspected before TShark stops.",
    },
  ],
  readelf: [
    {
      name: "section",
      label: "Inspection Section",
      controlType: "select",
      defaultDisplay: "headers",
      allowedRangeDisplay: "headers | sections | symbols | dynamic | relocs | notes",
      tier: "basic",
      description: "Select which static ELF table readelf inspects inside bwrap+seccomp.",
    },
    {
      name: "wide",
      label: "Wide Output (-W)",
      controlType: "checkbox",
      defaultDisplay: "true",
      allowedRangeDisplay: "boolean",
      tier: "advanced",
      description: "Allow output lines wider than 80 columns without truncation.",
    },
  ],
  objdump: [
    {
      name: "mode",
      label: "Inspection Mode",
      controlType: "select",
      defaultDisplay: "headers",
      allowedRangeDisplay: "headers | sections | symbols | disassemble",
      tier: "basic",
      description: "Select headers, sections, symbols, or static disassembly inside bwrap+seccomp.",
    },
    {
      name: "intel_syntax",
      label: "Intel Syntax (-M intel)",
      controlType: "checkbox",
      defaultDisplay: "true",
      allowedRangeDisplay: "boolean",
      tier: "advanced",
      description: "Use Intel disassembly syntax when disassembling x86 binaries.",
    },
  ],
  pdfid: [
    {
      name: "all_names",
      label: "All PDF Names (-a)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Display all PDF object names found instead of standard suspicious tags only.",
    },
    {
      name: "extra",
      label: "Extra Metadata (-e)",
      controlType: "checkbox",
      defaultDisplay: "false",
      allowedRangeDisplay: "boolean",
      tier: "advanced",
      description: "Display extra PDF structural counters and date fields.",
    },
  ],
  sevenz: [
    {
      name: "technical",
      label: "Technical Listing (-slt)",
      controlType: "checkbox",
      defaultDisplay: "true",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Show detailed compression, encryption, and CRC metadata (strictly list-only).",
    },
  ],
  steghide_info: [],
  upx_info: [
    {
      name: "test_integrity",
      label: "Verify Packed Integrity (-t)",
      controlType: "checkbox",
      defaultDisplay: "false (-l list)",
      allowedRangeDisplay: "boolean",
      tier: "basic",
      description: "Check UPX stream integrity instead of listing packer ratios (never unpacks).",
    },
  ],
};

export interface FileToolDraft {
  brief: boolean;
  mime: boolean;
}

export interface StringsToolDraft {
  minLenInput: string;
  encoding: StringsEncoding;
  offsetRadix: StringsOffsetRadix;
}

export interface ExiftoolToolDraft {
  jsonOutput: boolean;
  numeric: boolean;
}

export interface BinwalkToolDraft {
  searchAll: boolean;
  verbose: boolean;
}

export interface TsharkToolDraft {
  mode: TsharkMode;
  maxPacketsInput: string;
}

export interface ReadelfToolDraft {
  section: ReadelfSection;
  wide: boolean;
}

export interface ObjdumpToolDraft {
  mode: ObjdumpMode;
  intelSyntax: boolean;
}

export interface PdfidToolDraft {
  allNames: boolean;
  extra: boolean;
}

export interface SevenzToolDraft {
  technical: boolean;
}

export type SteghideInfoToolDraft = Record<string, never>;

export interface UpxInfoToolDraft {
  testIntegrity: boolean;
}

export interface ToolParamsDraftMap {
  file: FileToolDraft;
  strings: StringsToolDraft;
  exiftool: ExiftoolToolDraft;
  binwalk: BinwalkToolDraft;
  tshark: TsharkToolDraft;
  readelf: ReadelfToolDraft;
  objdump: ObjdumpToolDraft;
  pdfid: PdfidToolDraft;
  sevenz: SevenzToolDraft;
  steghide_info: SteghideInfoToolDraft;
  upx_info: UpxInfoToolDraft;
}

export type ToolParamFieldErrors = Partial<Record<string, string>>;

export type ToolParamsValidationResult =
  | {
      valid: true;
      params: Record<string, unknown>;
      fieldErrors: ToolParamFieldErrors;
    }
  | {
      valid: false;
      params: null;
      fieldErrors: ToolParamFieldErrors;
      summaryError: string;
    };

export function createDefaultFileDraft(): FileToolDraft {
  return { brief: false, mime: false };
}

export function createDefaultStringsDraft(): StringsToolDraft {
  return { minLenInput: "4", encoding: "s", offsetRadix: "x" };
}

export function createDefaultExiftoolDraft(): ExiftoolToolDraft {
  return { jsonOutput: false, numeric: false };
}

export function createDefaultBinwalkDraft(): BinwalkToolDraft {
  return { searchAll: false, verbose: false };
}

export function createDefaultTsharkDraft(): TsharkToolDraft {
  return { mode: "summary", maxPacketsInput: "500" };
}

export function createDefaultReadelfDraft(): ReadelfToolDraft {
  return { section: "headers", wide: true };
}

export function createDefaultObjdumpDraft(): ObjdumpToolDraft {
  return { mode: "headers", intelSyntax: true };
}

export function createDefaultPdfidDraft(): PdfidToolDraft {
  return { allNames: false, extra: false };
}

export function createDefaultSevenzDraft(): SevenzToolDraft {
  return { technical: true };
}

export function createDefaultSteghideInfoDraft(): SteghideInfoToolDraft {
  return {};
}

export function createDefaultUpxInfoDraft(): UpxInfoToolDraft {
  return { testIntegrity: false };
}

export function createInitialToolParamsDraftMap(): ToolParamsDraftMap {
  return {
    file: createDefaultFileDraft(),
    strings: createDefaultStringsDraft(),
    exiftool: createDefaultExiftoolDraft(),
    binwalk: createDefaultBinwalkDraft(),
    tshark: createDefaultTsharkDraft(),
    readelf: createDefaultReadelfDraft(),
    objdump: createDefaultObjdumpDraft(),
    pdfid: createDefaultPdfidDraft(),
    sevenz: createDefaultSevenzDraft(),
    steghide_info: createDefaultSteghideInfoDraft(),
    upx_info: createDefaultUpxInfoDraft(),
  };
}

export function resetSingleToolParamsDraft(
  prev: ToolParamsDraftMap,
  toolId: AllowlistedToolId,
): ToolParamsDraftMap {
  switch (toolId) {
    case "file":
      return { ...prev, file: createDefaultFileDraft() };
    case "strings":
      return { ...prev, strings: createDefaultStringsDraft() };
    case "exiftool":
      return { ...prev, exiftool: createDefaultExiftoolDraft() };
    case "binwalk":
      return { ...prev, binwalk: createDefaultBinwalkDraft() };
    case "tshark":
      return { ...prev, tshark: createDefaultTsharkDraft() };
    case "readelf":
      return { ...prev, readelf: createDefaultReadelfDraft() };
    case "objdump":
      return { ...prev, objdump: createDefaultObjdumpDraft() };
    case "pdfid":
      return { ...prev, pdfid: createDefaultPdfidDraft() };
    case "sevenz":
      return { ...prev, sevenz: createDefaultSevenzDraft() };
    case "steghide_info":
      return { ...prev, steghide_info: createDefaultSteghideInfoDraft() };
    case "upx_info":
      return { ...prev, upx_info: createDefaultUpxInfoDraft() };
  }
}

export function isToolDraftModified(
  toolId: AllowlistedToolId,
  drafts: ToolParamsDraftMap,
): boolean {
  switch (toolId) {
    case "file":
      return drafts.file.brief !== false || drafts.file.mime !== false;
    case "strings":
      return (
        drafts.strings.minLenInput.trim() !== "4" ||
        drafts.strings.encoding !== "s" ||
        drafts.strings.offsetRadix !== "x"
      );
    case "exiftool":
      return drafts.exiftool.jsonOutput !== false || drafts.exiftool.numeric !== false;
    case "binwalk":
      return drafts.binwalk.searchAll !== false || drafts.binwalk.verbose !== false;
    case "tshark":
      return (
        drafts.tshark.mode !== "summary" ||
        drafts.tshark.maxPacketsInput.trim() !== "500"
      );
    case "readelf":
      return drafts.readelf.section !== "headers" || drafts.readelf.wide !== true;
    case "objdump":
      return drafts.objdump.mode !== "headers" || drafts.objdump.intelSyntax !== true;
    case "pdfid":
      return drafts.pdfid.allNames !== false || drafts.pdfid.extra !== false;
    case "sevenz":
      return drafts.sevenz.technical !== true;
    case "steghide_info":
      return false;
    case "upx_info":
      return drafts.upx_info.testIntegrity !== false;
  }
}

export function countModifiedAdvancedParams(
  toolId: AllowlistedToolId,
  drafts: ToolParamsDraftMap,
): number {
  switch (toolId) {
    case "file":
    case "tshark":
    case "sevenz":
    case "steghide_info":
    case "upx_info":
      return 0;
    case "strings":
      return (
        (drafts.strings.encoding !== "s" ? 1 : 0) +
        (drafts.strings.offsetRadix !== "x" ? 1 : 0)
      );
    case "exiftool":
      return drafts.exiftool.numeric ? 1 : 0;
    case "binwalk":
      return drafts.binwalk.searchAll ? 1 : 0;
    case "readelf":
      return drafts.readelf.wide !== true ? 1 : 0;
    case "objdump":
      return drafts.objdump.intelSyntax !== true ? 1 : 0;
    case "pdfid":
      return drafts.pdfid.extra ? 1 : 0;
  }
}

export function toolHasAdvancedParams(toolId: AllowlistedToolId): boolean {
  return ALLOWLISTED_TOOL_PARAM_CATALOG[toolId].some((p) => p.tier === "advanced");
}

function parseStrictBoundedInt(
  raw: string,
  min: number,
  max: number,
): { ok: true; value: number } | { ok: false } {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return { ok: false };
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    return { ok: false };
  }
  return { ok: true, value: num };
}

export function validateAndBuildToolParams(
  toolId: AllowlistedToolId,
  drafts: ToolParamsDraftMap,
): ToolParamsValidationResult {
  if (!(ALLOWLISTED_TOOL_IDS as readonly string[]).includes(toolId)) {
    return {
      valid: false,
      params: null,
      fieldErrors: { tool_id: "Unsupported tool selected." },
      summaryError: "Unsupported tool selected.",
    };
  }

  switch (toolId) {
    case "file": {
      const d = drafts.file;
      return {
        valid: true,
        params: {
          brief: Boolean(d.brief),
          mime: Boolean(d.mime),
        },
        fieldErrors: {},
      };
    }

    case "strings": {
      const d = drafts.strings;
      const errors: ToolParamFieldErrors = {};
      const parsedMin = parseStrictBoundedInt(d.minLenInput, 3, 64);
      if (!parsedMin.ok) {
        errors.min_len = "Minimum string length must be an integer between 3 and 64.";
      }
      if (!(STRINGS_ENCODINGS as readonly string[]).includes(d.encoding)) {
        errors.encoding = "Encoding must be one of s, S, l, b, L, or B.";
      }
      if (!(STRINGS_OFFSET_RADICES as readonly string[]).includes(d.offsetRadix)) {
        errors.offset_radix = "Offset format must be one of none, x, d, or o.";
      }
      const firstErr = Object.values(errors).find(Boolean);
      if (firstErr || !parsedMin.ok) {
        return {
          valid: false,
          params: null,
          fieldErrors: errors,
          summaryError: firstErr ?? "Invalid strings parameters.",
        };
      }
      return {
        valid: true,
        params: {
          min_len: parsedMin.value,
          encoding: d.encoding,
          offset_radix: d.offsetRadix,
        },
        fieldErrors: {},
      };
    }

    case "exiftool": {
      const d = drafts.exiftool;
      return {
        valid: true,
        params: {
          json_output: Boolean(d.jsonOutput),
          numeric: Boolean(d.numeric),
        },
        fieldErrors: {},
      };
    }

    case "binwalk": {
      const d = drafts.binwalk;
      return {
        valid: true,
        params: {
          search_all: Boolean(d.searchAll),
          verbose: Boolean(d.verbose),
        },
        fieldErrors: {},
      };
    }

    case "tshark": {
      const d = drafts.tshark;
      const errors: ToolParamFieldErrors = {};
      if (!(TSHARK_MODES as readonly string[]).includes(d.mode)) {
        errors.mode = "Mode must be one of summary, protocols, conversations, dns, http, or tls.";
      }
      const parsedCap = parseStrictBoundedInt(d.maxPacketsInput, 1, 5000);
      if (!parsedCap.ok) {
        errors.max_packets = "Packet cap must be an integer between 1 and 5000.";
      }
      const firstErr = Object.values(errors).find(Boolean);
      if (firstErr || !parsedCap.ok) {
        return {
          valid: false,
          params: null,
          fieldErrors: errors,
          summaryError: firstErr ?? "Invalid tshark parameters.",
        };
      }
      return {
        valid: true,
        params: {
          mode: d.mode,
          max_packets: parsedCap.value,
        },
        fieldErrors: {},
      };
    }

    case "readelf": {
      const d = drafts.readelf;
      if (!(READELF_SECTIONS as readonly string[]).includes(d.section)) {
        return {
          valid: false,
          params: null,
          fieldErrors: { section: "Invalid readelf section selected." },
          summaryError: "Invalid readelf section selected.",
        };
      }
      return {
        valid: true,
        params: { section: d.section, wide: Boolean(d.wide) },
        fieldErrors: {},
      };
    }

    case "objdump": {
      const d = drafts.objdump;
      if (!(OBJDUMP_MODES as readonly string[]).includes(d.mode)) {
        return {
          valid: false,
          params: null,
          fieldErrors: { mode: "Invalid objdump mode selected." },
          summaryError: "Invalid objdump mode selected.",
        };
      }
      return {
        valid: true,
        params: { mode: d.mode, intel_syntax: Boolean(d.intelSyntax) },
        fieldErrors: {},
      };
    }

    case "pdfid": {
      const d = drafts.pdfid;
      return {
        valid: true,
        params: { all_names: Boolean(d.allNames), extra: Boolean(d.extra) },
        fieldErrors: {},
      };
    }

    case "sevenz": {
      return {
        valid: true,
        params: { technical: Boolean(drafts.sevenz.technical) },
        fieldErrors: {},
      };
    }

    case "steghide_info": {
      return {
        valid: true,
        params: {},
        fieldErrors: {},
      };
    }

    case "upx_info": {
      return {
        valid: true,
        params: { test_integrity: Boolean(drafts.upx_info.testIntegrity) },
        fieldErrors: {},
      };
    }
  }
}
