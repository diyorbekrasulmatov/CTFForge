import { inspectElf } from "./elf";
import { inspectPe } from "./pe";
import type { BinaryMetadata } from "./types";

export const MAX_BINARY = 16 * 1024 * 1024;
const SAMPLE_BYTES = 1024 * 1024;

// Only count printable runs. Never decode a file-controlled string into output.
export function countRuns(bytes: Uint8Array) {
  let ascii = 0, wide = 0, narrowLength = 0;
  const wideLengths = [0, 0]; // Independent aligned and unaligned UTF-16LE runs.
  const end = Math.min(bytes.length, SAMPLE_BYTES);
  for (let i = 0; i < end; ++i) {
    const printable = bytes[i]! >= 32 && bytes[i]! <= 126;
    narrowLength = printable ? narrowLength + 1 : 0;
    const parity = i % 2;
    wideLengths[parity] = printable && i + 1 < end && bytes[i + 1] === 0
      ? wideLengths[parity]! + 1 : 0;
    if (narrowLength === 4) ++ascii;
    if (wideLengths[parity] === 4) ++wide;
  }
  return { ascii, wide, sampled: bytes.length > end };
}

export function inspectBinary(buffer: ArrayBuffer): BinaryMetadata {
  if (buffer.byteLength > MAX_BINARY || buffer.byteLength < 4) throw new Error("Invalid input size");
  const view = new DataView(buffer);
  let meta: BinaryMetadata;
  if (view.getUint32(0) === 0x7f454c46) meta = inspectElf(view);
  else if (view.getUint16(0) === 0x4d5a) meta = inspectPe(view);
  else throw new Error("Unsupported file format");
  const { ascii, wide, sampled } = countRuns(new Uint8Array(buffer));
  return {
    ...meta,
    partial: meta.partial || sampled,
    facts: [
      { label: "File size", value: buffer.byteLength + " bytes" },
      { label: "Sections", value: String(meta.sections) },
      ...meta.facts,
      { label: "String sample", value: sampled ? "First 1 MiB" : "Entire file" },
      { label: "ASCII runs", value: String(ascii) },
      { label: "UTF-16LE ASCII runs", value: String(wide) },
    ],
  };
}

// Synthetic header only, with no instructions or executable segments.
export function exampleHeader(): ArrayBuffer {
  const buffer = new ArrayBuffer(64);
  new Uint8Array(buffer).set([0x7f, 69, 76, 70, 2, 1, 1]);
  const header = new DataView(buffer);
  header.setUint16(16, 1, true);
  header.setUint16(18, 62, true);
  header.setUint32(20, 1, true);
  header.setUint16(52, 64, true);
  header.setUint16(54, 56, true);
  header.setUint16(58, 64, true);
  return buffer;
}
