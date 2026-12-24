import type { BinaryMetadata } from "./types";

const machines: Record<number, string> = {
  3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S390", 40: "ARM",
  62: "x86-64", 183: "AArch64", 243: "RISC-V", 247: "BPF", 258: "LoongArch",
};
const kinds = ["Unspecified", "Relocatable", "Executable", "Shared object", "Core"];
const canaries = ["__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"];
const fortified = [
  "__memcpy_chk", "__memmove_chk", "__memset_chk", "__strcpy_chk", "__strncpy_chk",
  "__strcat_chk", "__strncat_chk", "__printf_chk", "__fprintf_chk", "__sprintf_chk",
  "__snprintf_chk", "__vsnprintf_chk", "__read_chk", "__fread_chk", "__recv_chk",
];

function requireValid(ok: boolean): void {
  if (!ok) throw new Error("Invalid or unsupported ELF metadata.");
}

/** Static declarations only. No addresses, section names or strings leave the parser. */
export function inspectElf(view: DataView): BinaryMetadata {
  const size = view.byteLength;
  requireValid(size >= 52 && size <= 16 * 1024 * 1024 && view.getUint32(0) === 0x7f454c46);
  const wide = view.getUint8(4) === 2;
  const little = view.getUint8(5) === 1;
  const headerSize = wide ? 64 : 52;
  requireValid((wide || view.getUint8(4) === 1) && (little || view.getUint8(5) === 2)
    && view.getUint8(6) === 1 && size >= headerSize);

  const u16 = (at: number) => view.getUint16(at, little);
  const u32 = (at: number) => view.getUint32(at, little);
  const word = (at: number) => wide ? Number(view.getBigUint64(at, little)) : u32(at);
  const inFile = (start: number, length: number) => requireValid(start <= size && length <= size - start);
  const type = u16(16);
  const tail = wide ? 52 : 40;
  requireValid(u32(20) === 1 && u16(tail) === headerSize);
  const programs = word(wide ? 32 : 28);
  const sections = word(wide ? 40 : 32);
  const phSize = u16(tail + 2);
  const phCount = u16(tail + 4);
  const shSize = u16(tail + 6);
  const shCount = u16(tail + 8);
  const names = u16(tail + 10);
  // Reject extended numbering, overlapping headers and oversized tables before iteration.
  requireValid(phCount <= 1024 && shCount <= 8192 && (!names || names < shCount));
  requireValid(phCount ? programs >= headerSize && phSize === (wide ? 56 : 32) : !programs);
  requireValid(shCount ? sections >= headerSize && shSize === (wide ? 64 : 40) : !sections);
  inFile(programs, phCount * phSize);
  inFile(sections, shCount * shSize);
  requireValid(programs + phCount * phSize <= sections || sections + shCount * shSize <= programs);

  let nx = "Unknown";
  let relro = false;
  let interpreter = false;
  let dynamic = false;
  let terminated = false;
  let bindNow = false;
  let pie = false;
  let rpath = false;
  let runpath = false;
  for (let i = 0; i < phCount; i++) {
    const entry = programs + i * phSize;
    const segment = u32(entry);
    if (segment === 0) continue;
    const offset = word(entry + (wide ? 8 : 4));
    const length = word(entry + (wide ? 32 : 16));
    inFile(offset, length);
    if (segment === 1) requireValid(length <= word(entry + (wide ? 40 : 20)));
    if (segment === 3) {
      requireValid(!interpreter && length > 1 && view.getUint8(offset + length - 1) === 0);
      interpreter = true;
    }
    if (segment === 0x6474e551) { // PT_GNU_STACK
      requireValid(nx === "Unknown");
      nx = u32(entry + (wide ? 4 : 24)) & 1 ? "Executable stack" : "Non-executable stack";
    }
    if (segment === 0x6474e552 && word(entry + (wide ? 40 : 20))) relro = true; // PT_GNU_RELRO
    if (segment !== 2) continue; // PT_DYNAMIC
    const stride = wide ? 16 : 8;
    requireValid(!dynamic && length > 0 && length % stride === 0);
    dynamic = true;
    for (let j = 0; j < Math.min(length / stride, 4096); j++) {
      const at = offset + j * stride;
      const tag = word(at);
      if (tag === 0) {
        terminated = true;
        break;
      }
      // Only the low 32 bits of DT_FLAGS and DT_FLAGS_1 are relevant.
      const flags = u32(at + (wide && !little ? 12 : stride / 2));
      if (tag === 15) rpath = true;
      if (tag === 29) runpath = true;
      if (tag === 24 || (tag === 30 && (flags & 8)) || (tag === 0x6ffffffb && (flags & 1))) bindNow = true;
      if (tag === 0x6ffffffb && (flags & 0x08000000)) pie = true;
    }
    requireValid(terminated || length / stride > 4096);
  }

  const sectionType = (index: number) => u32(sections + index * shSize + 4);
  const compressed = (index: number) => u32(sections + index * shSize + (wide && !little ? 12 : 8)) & 0x800;
  const sectionStart = (index: number) => sections + index * shSize + (wide ? 24 : 16);
  const sectionOffset = (index: number) => word(sectionStart(index));
  const sectionLength = (index: number) => word(sectionStart(index) + (wide ? 8 : 4));
  if (shCount) requireValid(sectionType(0) === 0);
  if (names) requireValid(sectionType(names) === 3);
  let symbols = 0;
  let imports = 0;
  let hasSymbols = false;
  let hasDynSymbols = false;
  let canary = false;
  let fortify = false;
  let symbolLimit = false;
  let importLimit = false;
  const symbolSize = wide ? 24 : 16;
  for (let i = 1; i < shCount; i++) {
    const section = sectionType(i);
    if (section === 0 || section === 8) continue; // SHT_NULL and SHT_NOBITS
    const offset = sectionOffset(i);
    const length = sectionLength(i);
    inFile(offset, length);
    if (section !== 2 && section !== 11) continue; // SHT_SYMTAB or SHT_DYNSYM
    const header = sections + i * shSize;
    const link = u32(header + (wide ? 40 : 24));
    requireValid(link < shCount && sectionType(link) === 3 && !compressed(i) && !compressed(link));
    requireValid(word(header + (wide ? 56 : 36)) === symbolSize && length >= symbolSize && length % symbolSize === 0);
    const strings = sectionOffset(link);
    const stringSize = sectionLength(link);
    inFile(strings, stringSize);
    requireValid(stringSize > 0 && !view.getUint8(strings) && !view.getUint8(strings + stringSize - 1));
    hasSymbols = true;
    hasDynSymbols ||= section === 11;
    const count = length / symbolSize - 1; // Entry zero is reserved.
    symbols += count;
    // A global budget bounds work even for thousands of overlapping symbol tables.
    if (symbols > 65536) {
      symbolLimit = true;
      importLimit ||= section === 11;
      continue;
    }
    for (let j = 1; j <= count; j++) {
      const at = offset + j * symbolSize;
      const name = u32(at);
      requireValid(name < stringSize);
      if (!name) continue;
      const binding = view.getUint8(at + (wide ? 4 : 12)) >> 4;
      if (section === 11 && (binding === 1 || binding === 2) && !u16(at + (wide ? 6 : 14))) imports++;
      // Compare fixed ASCII names in place. Never decode or scan arbitrary strings.
      if (view.getUint8(strings + name) !== 95 || (canary && fortify)) continue;
      const matches = (known: string) => {
        if (name + known.length >= stringSize || view.getUint8(strings + name + known.length)) return false;
        for (let k = 0; k < known.length; k++) {
          if (view.getUint8(strings + name + k) !== known.charCodeAt(k)) return false;
        }
        return true;
      };
      canary ||= canaries.some(matches);
      fortify ||= fortified.some(matches);
    }
  }

  const symbolSignal = (found: boolean) => found ? "Symbol present"
    : hasSymbols && !symbolLimit ? "No matched symbol" : "Unknown";
  const pathSignal = (found: boolean) => found ? "Tag present" : terminated ? "Tag absent" : "Unknown";
  return {
    format: "ELF",
    architecture: machines[u16(18)] ?? "Unknown",
    bits: wide ? 64 : 32,
    endian: little ? "Little" : "Big",
    kind: type === 3 && pie ? "Position-independent executable"
      : type === 3 && interpreter ? "Likely position-independent executable" : kinds[type] ?? "Unknown",
    sections: shCount,
    partial: symbolLimit || (dynamic && !terminated),
    facts: [
      { label: "Program headers", value: String(phCount) },
      { label: "Symbol entries", value: hasSymbols ? String(symbols) : "Unknown" },
      { label: "Imported dynamic symbols", value: hasDynSymbols && !importLimit ? String(imports) : "Unknown" },
      { label: "NX", value: nx },
      { label: "PIE", value: type === 2 ? "Fixed executable" : type !== 3 ? "Unknown"
        : pie ? "Declared" : interpreter ? "Likely" : "Unknown" },
      { label: "RELRO", value: !relro ? (phCount ? "No segment" : "Unknown")
        : bindNow ? "Full" : terminated ? "Partial" : "Segment present" },
      { label: "Canary", value: symbolSignal(canary) },
      { label: "FORTIFY", value: symbolSignal(fortify) },
      { label: "RPATH", value: pathSignal(rpath) },
      { label: "RUNPATH", value: pathSignal(runpath) },
    ],
  };
}
