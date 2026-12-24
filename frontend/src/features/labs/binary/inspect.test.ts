import { countRuns, exampleHeader, inspectBinary, MAX_BINARY } from "./inspect";

function check(condition: boolean, message: string) {
  if (!condition) throw new Error(message);
}

function rejects(buffer: ArrayBuffer) {
  try {
    inspectBinary(buffer);
  } catch (error) {
    check(error instanceof Error && !error.message.includes("privateMarker"), "No data in error");
    return;
  }
  throw new Error("Expected rejection");
}

const header = exampleHeader();
const sample = inspectBinary(header);
check(sample.bits === 64 && sample.format === "ELF" && !sample.partial, "Synthetic header");
for (let size = 0; size < header.byteLength; size++) rejects(header.slice(0, size));
rejects(new TextEncoder().encode("privateMarker").buffer);
rejects(new TextEncoder().encode("MZprivateMarker").buffer);
const bytes = new Uint8Array(MAX_BINARY + 1);
bytes.set(new Uint8Array(header));
bytes.set(new TextEncoder().encode("privateMarker"), 70);
rejects(bytes.buffer);
const result = inspectBinary(bytes.buffer.slice(0, MAX_BINARY));
check(result.partial && !JSON.stringify(result).includes("privateMarker"), "Capped scan and no source echo");

for (const shift of [0, 1]) {
  const wide = new Uint8Array(shift + 24);
  wide.set([65,0,66,0,67,0,68,0,69,0,0,0,70,0,71,0,72,0,73,0], shift);
  check(countRuns(wide).wide === 2 && !countRuns(wide).ascii, "Wide runs at either alignment");
}
check(countRuns(new Uint8Array([32, 33, 34, 126, 127, 35, 36, 37])).ascii === 1, "Printable boundary");
const end = new Uint8Array(1024 * 1024 + 2);
end.fill(65, end.length - 5);
check(countRuns(end).ascii === 0 && countRuns(end).sampled, "No cross-budget reads");

// Independent string-based reference on a bounded, deterministic generated corpus.
let seed = 137;
for (let n = 0; n < 300; ++n) {
  const data = Uint8Array.from({ length: n }, () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return [0, 0, 32, 65, 126, 255, 31, 80][seed >>> 29]!;
  });
  const actual = countRuns(data);
  const text = String.fromCharCode(...data);
  check(actual.ascii === (text.match(/[ -~]{4,}/g)?.length ?? 0), "Narrow count");
  check(actual.wide === (text.match(/(?:[ -~]\x00){4,}/g)?.length ?? 0), "Wide count");
}
