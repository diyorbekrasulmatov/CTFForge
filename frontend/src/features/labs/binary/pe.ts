import type { BinaryMetadata } from "./types";

const machines = new Map([
  [0x014c, "x86"], [0x8664, "x86-64"], [0x01c0, "ARM"], [0x01c4, "ARM"],
  [0xaa64, "ARM64"], [0xa641, "ARM64EC"], [0xa64e, "ARM64X"], [0x0200, "IA-64"],
]);

function requireValid(ok: boolean): asserts ok {
  if (!ok) throw new Error("Invalid or unsupported PE image.");
}

/** Count structural records only. Never resolve function addresses or read names. */
export function inspectPe(view: DataView): BinaryMetadata {
  const length = view.byteLength;
  const u16 = (at: number) => view.getUint16(at, true);
  const u32 = (at: number) => view.getUint32(at, true);
  requireValid(length >= 64 && length <= 16 * 1024 * 1024 && u16(0) === 0x5a4d);
  const pe = u32(60);
  requireValid(pe >= 64 && pe + 24 <= length && u32(pe) === 0x4550);
  const architecture = machines.get(u16(pe + 4)) ?? "Unknown";
  const sections = u16(pe + 6);
  const symbols = u32(pe + 16);
  const symbolStart = u32(pe + 12);
  requireValid(!symbols || (symbolStart > 0 && symbolStart + 18 * symbols <= length));

  const optional = pe + 24;
  const table = optional + u16(pe + 20);
  requireValid(sections >= 1 && sections <= 96 && table + 40 * sections <= length);
  const magic = u16(optional);
  requireValid(magic === 0x10b || magic === 0x20b);
  const bits = magic === 0x10b ? 32 : 64;
  const directories = optional + (bits === 32 ? 96 : 112);
  requireValid(directories <= table);
  const declared = u32(directories - 4);
  requireValid(declared <= 16 && directories + declared * 8 <= table);
  const headers = u32(optional + 60);
  requireValid(table + 40 * sections <= headers && headers <= length);
  const flags = u16(optional + 70);

  // A directory must fit in one unambiguous, file-backed range. Virtual
  // zero-fill cannot supply bytes for a descriptor or a terminator.
  const spans = [{ start: 0, end: headers, raw: 0, size: headers }];
  let executable = 0;
  let writable = 0;
  for (let at = table; at < table + 40 * sections; at += 40) {
    const start = u32(at + 12);
    const size = u32(at + 16);
    const raw = u32(at + 20);
    const end = start + Math.max(u32(at + 8), size);
    requireValid(end <= 2 ** 32 && (!size || raw + size <= length));
    for (const span of spans) {
      if (size && span.size) requireValid(raw >= span.raw + span.size || raw + size <= span.raw);
      if (start < end) requireValid(start >= span.end || end <= span.start);
    }
    if (start < end) spans.push({ start, end, raw, size });
    const traits = u32(at + 36);
    if (traits & 0x20000000) executable++;
    if (traits & 0x80000000) writable++;
  }
  function locate(rva: number, size: number) {
    const span = spans.find(s => rva >= s.start && rva + size <= s.start + s.size);
    requireValid(rva > 0 && size > 0 && !!span);
    return { at: span.raw + rva - span.start, limit: span.raw + span.size };
  }
  function directory(index: number) {
    if (index >= declared) return;
    const row = directories + 8 * index;
    const rva = u32(row);
    const size = u32(row + 4);
    if (!rva && !size) return;
    return { at: locate(rva, size).at, size };
  }

  // Shared budget across exports, descriptors and *all* thunk walks,
  // including duplicates pointing into the same table.
  let remaining = 65_536;
  function countExports() {
    const data = directory(0);
    if (!data) return 0;
    requireValid(data.size >= 40);
    const slots = u32(data.at + 20);
    if (!slots) return 0;
    const { at } = locate(u32(data.at + 28), slots * 4);
    let count = 0;
    for (let i = 0; i < slots; i++) {
      if (!remaining) return;
      remaining--;
      if (u32(at + i * 4)) count++;
    }
    return count;
  }
  function countImports() {
    const data = directory(1);
    let libraries = 0;
    let entries = 0;
    if (!data) return { libraries, entries };
    const width = bits / 8;
    for (let row = data.at; row + 20 <= data.at + data.size; row += 20) {
      if (!remaining) return;
      remaining--;
      const lookup = u32(row);
      const address = u32(row + 16);
      if (!lookup && !address && !u32(row + 4) && !u32(row + 8) && !u32(row + 12)) {
        return { libraries, entries };
      }
      requireValid(!!u32(row + 12) && !!address);
      libraries++;
      const { at, limit } = locate(lookup || address, width);
      for (let slot = at; ; slot += width) {
        if (!remaining) return;
        remaining--;
        requireValid(slot + width <= limit);
        if (!u32(slot) && (width === 4 || !u32(slot + 4))) break;
        entries++;
      }
    }
    throw new Error("Invalid or unsupported PE image.");
  }
  const exports = countExports();
  const imports = countImports();
  const count = (n?: number) => n === undefined ? "Unknown" : String(n);
  const flag = (bit: number) => flags & bit ? "Set" : "Clear";
  const characteristics = u16(pe + 22);
  const kind = !(characteristics & 2) ? "Unknown" : characteristics & 0x2000 ? "DLL" : "Executable";
  return {
    format: "PE", bits, endian: "Little", sections, architecture,
    kind,
    partial: kind === "Unknown" || architecture === "Unknown" || !imports || exports === undefined,
    facts: [
      { label: "Executable sections", value: count(executable) },
      { label: "Writable sections", value: count(writable) },
      { label: "Import descriptors", value: count(imports?.libraries) },
      { label: "Import entries", value: count(imports?.entries) },
      { label: "Occupied export slots", value: count(exports) },
      { label: "COFF symbol records", value: count(symbols) },
      { label: "NX compatibility flag", value: flag(0x0100) },
      { label: "Dynamic base flag", value: flag(0x0040) },
      { label: "Control flow guard flag", value: flag(0x4000) },
    ],
  };
}
