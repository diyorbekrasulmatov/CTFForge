import { inspectPe } from "./pe";

function check(ok: boolean, message: string) {
  if (!ok) throw new Error(message);
}

const pe = 0x80;
const optional = pe + 24;
const marker = "testName";

// All offsets below are relative to a nonzero DataView start.
function fixture(wide = false, size = 0x400) {
  const view = new DataView(new ArrayBuffer(0x240 + size), 8, 0x230 + size);
  const set = (offset: number, value: number) => view.setUint32(offset, value, true);
  const word = (offset: number, value: number) => view.setUint16(offset, value, true);
  const dir = optional + (wide ? 112 : 96);
  const section = dir + 128;
  word(0, 0x5a4d);
  set(60, pe);
  set(pe, 0x4550);
  word(pe + 4, wide ? 0x8664 : 0x14c);
  word(pe + 6, 1);
  set(pe + 12, 0x200 + size);
  set(pe + 16, 2);
  word(pe + 20, section - optional);
  word(pe + 22, wide ? 0x2002 : 2);
  word(optional, wide ? 0x20b : 0x10b);
  set(optional + 60, 0x200);
  word(optional + 70, wide ? 0x4140 : 0x100);
  set(dir - 4, 16);
  set(dir, 0x1000);
  set(dir + 4, 0x80);
  set(dir + 8, 0x1080);
  set(dir + 12, 40);
  for (let i = 0; i < marker.length; i++) {
    view.setUint8(section + i, marker.charCodeAt(i));
    view.setUint8(0x380 + i, marker.charCodeAt(i));
  }
  set(section + 8, size);
  set(section + 12, 0x1000);
  set(section + 16, size);
  set(section + 20, 0x200);
  set(section + 36, 0x80000000);
  // One of the three export slots is empty.
  set(0x200 + 20, 3);
  set(0x200 + 28, 0x1040);
  set(0x240, 0x1180);
  set(0x248, 0x1188);
  // Omitted lookup table on PE32 exercises address-table fallback.
  set(0x280, wide ? 0x1100 : 0);
  set(0x28c, 0x1180);
  set(0x290, wide ? 0x1140 : 0x1100);
  set(0x300, 0x1180);
  set(wide ? 0x30c : 0x304, 0x80000000);
  return { view, set, word, dir, section };
}

type Result = ReturnType<typeof inspectPe>;
const fact = (result: Result, name: string) => result.facts.find(f => f.label === name)?.value;
for (const wide of [false, true]) {
  const { view } = fixture(wide);
  const result = inspectPe(view);
  check(!result.partial && result.format === "PE" && result.endian === "Little", "PE metadata");
  check(result.architecture === (wide ? "x86-64" : "x86") && result.bits === (wide ? 64 : 32), "Machine");
  check(result.kind === (wide ? "DLL" : "Executable") && result.sections === 1, "Image kind");
  check(fact(result, "Writable sections") === "1" && fact(result, "Executable sections") === "0", "Sections");
  check(fact(result, "Import descriptors") === "1" && fact(result, "Import entries") === "2", "Imports");
  check(fact(result, "Occupied export slots") === "2" && fact(result, "COFF symbol records") === "2", "Tables");
  check(fact(result, "NX compatibility flag") === "Set", "NX");
  check(fact(result, "Dynamic base flag") === (wide ? "Set" : "Clear"), "Dynamic base");
  check(fact(result, "Control flow guard flag") === (wide ? "Set" : "Clear"), "CFG");
  check(!JSON.stringify(result).includes(marker), "Withhold all file text");
}

function reject(view: DataView) {
  try {
    inspectPe(view);
  } catch (error) {
    check(error instanceof Error && error.constructor === Error && !error.message.includes(marker), "Fixed error");
    return;
  }
  throw new Error("Expected invalid PE rejection");
}
const missingFlag = fixture();
missingFlag.word(pe + 22, 0);
const uncertain = inspectPe(missingFlag.view);
check(uncertain.kind === "Unknown" && uncertain.partial, "Missing executable image flag");
const sample = fixture().view;
for (let length = 0; length < 0x624; length++) {
  reject(new DataView(sample.buffer, sample.byteOffset, length));
}
const tooLarge = new Uint8Array(16 * 1024 * 1024 + 1);
tooLarge.set(new Uint8Array(sample.buffer, sample.byteOffset, sample.byteLength));
reject(new DataView(tooLarge.buffer));

function invalid(change: (data: ReturnType<typeof fixture>) => void) {
  const data = fixture();
  change(data);
  reject(data.view);
}
invalid(({ word }) => word(0, 0));
invalid(({ set }) => set(60, 0xffffffff));
invalid(({ set }) => set(pe, 0));
invalid(({ word }) => word(pe + 6, 97));
invalid(({ word }) => word(pe + 20, 94));
invalid(({ word }) => word(optional, 0));
invalid(({ set }) => set(optional + 60, 0x100));
invalid(({ dir, set }) => set(dir - 4, 17));
invalid(({ section, set }) => set(section + 20, 0x100));
invalid(({ section, set }) => set(section + 12, 0xffffff00));
invalid(({ section, set, word }) => {
  word(pe + 6, 2);
  set(section + 48, 32);
  set(section + 52, 0x1100);
});
invalid(({ dir, set }) => set(dir + 4, 39));
invalid(({ set }) => set(0x200 + 20, 0xffffffff));
invalid(({ dir, set }) => set(dir + 12, 20));
invalid(({ set, section }) => {
  set(section + 8, 0x800);
  set(0x290, 0x13fc);
  set(0x5fc, 1); // No terminator in file-backed bytes.
});
{
  const { view, set, word, dir } = fixture();
  word(pe + 4, 0xffff);
  set(dir - 4, 0);
  const result = inspectPe(view);
  check(result.partial && result.architecture === "Unknown", "Unknown architecture");
  check(fact(result, "Import entries") === "0" && fact(result, "Occupied export slots") === "0", "No directories");
}
{
  const { view, set, dir } = fixture(false, 0x11000);
  set(dir + 12, 100);
  for (let row = 0x280; row < 0x2d0; row += 20) {
    set(row + 12, 0x1180);
    set(row + 16, 0x1200);
  }
  for (let slot = 0x400; slot < 0x10400; slot += 4) set(slot, 1);
  const result = inspectPe(view);
  check(result.partial && fact(result, "Import entries") === "Unknown", "Aggregate thunk budget");
}
console.log("Offline PE metadata tests passed.");
