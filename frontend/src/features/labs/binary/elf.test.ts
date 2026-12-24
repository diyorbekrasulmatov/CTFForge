import { inspectElf } from "./elf";

function check(ok: boolean, message: string): void {
  if (!ok) throw new Error(message);
}

function rejects(view: DataView): void {
  try {
    inspectElf(view);
  } catch (error) {
    check(error instanceof Error && error.message === "Invalid or unsupported ELF metadata.", "Fixed error");
    return;
  }
  throw new Error("Expected ELF rejection");
}

// Independent offsets for small synthetic headers, segments and sections.
function fixture(wide = true, little = true): DataView {
  const view = new DataView(new ArrayBuffer(1040), 16);
  const half = (at: number, n: number) => view.setUint16(at, n, little);
  const int = (at: number, n: number) => view.setUint32(at, n, little);
  const word = (at: number, n: number) => wide ? view.setBigUint64(at, BigInt(n), little) : int(at, n);
  const unit = wide ? 8 : 4;
  const tail = wide ? 52 : 40;
  const ph = wide ? 56 : 32;
  const sh = wide ? 64 : 40;
  const sym = wide ? 24 : 16;
  view.setUint32(0, 0x7f454c46);
  view.setUint8(4, wide ? 2 : 1);
  view.setUint8(5, little ? 1 : 2);
  view.setUint8(6, 1);
  half(16, 3);
  half(18, wide ? 62 : 40);
  int(20, 1);
  word(wide ? 32 : 28, 64);
  word(wide ? 40 : 32, 256);
  half(tail, wide ? 64 : 52);
  half(tail + 2, ph);
  half(tail + 4, 3);
  half(tail + 6, sh);
  half(tail + 8, 3);
  int(64, 0x6474e551);
  int(64 + (wide ? 4 : 24), 6);
  int(64 + ph, 0x6474e552);
  word(64 + ph + 5 * unit, 16);
  int(64 + 2 * ph, 2);
  word(64 + 2 * ph + unit, 512);
  word(64 + 2 * ph + 4 * unit, 8 * unit);
  word(512, 0x6ffffffb);
  word(512 + unit, 0x08000001);
  word(512 + 2 * unit, 15);
  word(512 + 3 * unit, 1);
  word(512 + 4 * unit, 29);
  word(512 + 5 * unit, 1);

  const table = 256 + sh;
  int(table + 4, 11);
  word(table + (wide ? 24 : 16), 640);
  word(table + (wide ? 32 : 20), 4 * sym);
  int(table + (wide ? 40 : 24), 2);
  word(table + (wide ? 56 : 36), sym);
  int(table + sh + 4, 3);
  word(table + sh + (wide ? 24 : 16), 768);
  word(table + sh + (wide ? 32 : 20), 128);
  const strings = new Uint8Array(view.buffer, view.byteOffset + 768, 128);
  let position = 1;
  for (const [index, name] of ["__stack_chk_fail", "__memcpy_chk", "sampleMarker"].entries()) {
    const entry = 640 + (index + 1) * sym;
    int(entry, position);
    strings.set(new TextEncoder().encode(name), position);
    position += name.length + 1;
    view.setUint8(entry + (wide ? 4 : 12), index === 0 ? 0x20 : 0x10);
    half(entry + (wide ? 6 : 14), index === 2 ? 1 : 0);
  }
  return view;
}

function facts(view: DataView) {
  return Object.fromEntries(inspectElf(view).facts.map(({ label, value }) => [label, value]));
}

for (const wide of [false, true]) {
  for (const little of [false, true]) {
    const view = fixture(wide, little);
    const meta = inspectElf(view);
    const result = facts(view);
    check(meta.format === "ELF" && !meta.partial && meta.sections === 3, "Metadata");
    check(meta.endian === (little ? "Little" : "Big") && meta.bits === (wide ? 64 : 32), "Class and order");
    check(meta.architecture === (wide ? "x86-64" : "ARM"), "Machine");
    check(result["Program headers"] === "3" && result["Symbol entries"] === "3", "Table counts");
    check(result["Imported dynamic symbols"] === "2", "Only undefined global and weak imports");
    check(result.NX === "Non-executable stack" && result.PIE === "Declared" && result.RELRO === "Full", "Program flags");
    check(result.Canary === "Symbol present" && result.FORTIFY === "Symbol present", "Known names");
    check(result.RPATH === "Tag present" && result.RUNPATH === "Tag present", "Path tag signals");
    check(!JSON.stringify(meta).includes("sampleMarker"), "No strings echoed");
    rejects(new DataView(view.buffer, view.byteOffset, 895));
  }
}

const inferred = fixture();
inferred.setBigUint64(520, 0n, true);
inferred.setUint32(64, 3, true);
inferred.setBigUint64(72, 900n, true);
inferred.setBigUint64(96, 2n, true);
inferred.setUint8(900, 65);
check(facts(inferred).PIE === "Likely" && inspectElf(inferred).kind.includes("Likely"), "Qualify inferred PIE");

const changed = fixture();
changed.setUint32(68, 7, true);
changed.setBigUint64(520, 0n, true);
changed.setBigUint64(528, 0n, true);
changed.setUint8(769 + "__stack_chk_fail".length, 65);
const flags = facts(changed);
check(flags.NX === "Executable stack" && flags.PIE === "Unknown" && flags.RELRO === "Partial", "Conservative statuses");
check(flags.RPATH === "Tag absent" && flags.Canary === "No matched symbol", "Require exact names and stop at DT_NULL");
changed.setBigUint64(160, 0n, true);
check(facts(changed).RELRO === "No segment", "An empty RELRO range provides no coverage");

const bare = fixture();
bare.setBigUint64(32, 0n, true);
bare.setBigUint64(40, 0n, true);
bare.setUint16(56, 0, true);
bare.setUint16(60, 0, true);
const unknown = facts(new DataView(bare.buffer, 16, 64));
check(unknown.NX === "Unknown" && unknown.RPATH === "Unknown" && unknown.Canary === "Unknown", "Unavailable data");

for (const change of [
  (v: DataView) => v.setUint8(0, 0),
  (v: DataView) => v.setUint8(4, 3),
  (v: DataView) => v.setUint8(5, 3),
  (v: DataView) => v.setBigUint64(40, 1n << 63n, true),
  (v: DataView) => v.setUint16(54, 1, true),
  (v: DataView) => v.setUint16(60, 0xffff, true),
  (v: DataView) => v.setBigUint64(560, 29n, true),
  (v: DataView) => v.setUint32(328, 0x800, true),
  (v: DataView) => v.setUint32(392, 0x800, true),
  (v: DataView) => v.setUint32(360, 99, true),
  (v: DataView) => v.setBigUint64(376, 1n, true),
  (v: DataView) => v.setUint32(664, 128, true),
]) {
  const view = fixture();
  change(view);
  rejects(view);
}

const large = new DataView(new ArrayBuffer(2 * 1024 * 1024));
new Uint8Array(large.buffer).set(new Uint8Array(fixture().buffer, 16));
large.setBigUint64(344, 1024n, true);
large.setBigUint64(352, 65538n * 24n, true);
const limited = facts(large);
check(inspectElf(large).partial && limited.Canary === "Unknown" && limited["Imported dynamic symbols"] === "Unknown",
  "Bounded symbol scan");
large.setBigUint64(184, 1024n, true);
large.setBigUint64(208, 4097n * 16n, true);
for (let i = 0; i < 4096; i++) large.setBigUint64(1024 + 16 * i, 1n, true);
check(facts(large).RPATH === "Unknown", "Bounded dynamic scan");
const oversized = new DataView(new ArrayBuffer(16 * 1024 * 1024 + 1));
new Uint8Array(oversized.buffer).set(new Uint8Array(fixture().buffer, 16));
rejects(oversized);
console.log("Offline ELF inspection tests passed.");
