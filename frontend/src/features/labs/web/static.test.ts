import { inspectJwt, inspectSource, MAX_JWT_INPUT } from "./static";
import { MAX_INPUT, MAX_OBSERVATIONS } from "./types";

function check(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function rejection(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    if (error instanceof Error && error.message && !error.message.includes("sampleMarker")) {
      return error.message;
    }
    throw new Error("Expected a fixed parser error.");
  }
  throw new Error("Expected input rejection.");
}

function encode(text: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(text)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

const header = encode(JSON.stringify({ alg: "sampleMarker" }));
const payload = encode(JSON.stringify({ sampleMarker: "雪", exp: 123456789 }));
const segment = encode("sampleMarker");
const compact = [header, payload, segment].join(".");
const result = inspectJwt(` \n${compact}\n`);
check(result.summary.includes("Unverified") && result.summary.includes("2 claims"), "Unverified counts");
check(!result.truncated && result.observations.length === 3, "Header, payload and signature");
check(result.observations.every((item) => item.level === "info"), "No trust indicator");
check(!/sampleMarker|雪|123456789/.test(JSON.stringify(result)), "No JWT fields echoed");
check(!JSON.stringify(result).includes(segment), "No encoded segment echoed");

const empty = encode("{}");
const unsigned = inspectJwt([encode('{"alg":"none"}'), empty, ""].join("."));
check(unsigned.observations.every((item) => item.level === "review"), "Unsigned and missing expiration");
const malformedFields = inspectJwt([empty, encode('{"exp":"sampleMarker"}'), segment].join("."));
check(malformedFields.observations[0]?.level === "review", "Missing algorithm");
check(malformedFields.observations[1]?.level === "review", "Non-numeric expiration");
check(!JSON.stringify(malformedFields).includes("sampleMarker"), "Malformed field stays local");

const invalidJwt = rejection(() => inspectJwt(""));
for (const invalid of [
  header, [header, payload].join("."), compact + ".", "." + payload + ".", header + "..",
  [header, payload, "A"].join("."), [header, payload, "AB"].join("."),
  [header, payload, "AA=="].join("."), [header, payload, "A+"].join("."),
  [encode("[]"), payload, ""].join("."), [header, encode("null"), ""].join("."),
  [header, encode("sampleMarker"), ""].join("."), [header, "_w", ""].join("."),
]) {
  check(rejection(() => inspectJwt(invalid)) === invalidJwt, "Sanitized compact format rejection");
}
check(inspectJwt(compact.padEnd(MAX_JWT_INPUT)).summary === result.summary, "JWT size boundary");
rejection(() => inspectJwt(compact.padEnd(MAX_JWT_INPUT + 1)));

const snippet = [
  "const apiKey = sampleMarker",
  "sampleView.innerHTML = sampleMarker",
  "eval(sampleMarker)",
  "router.get(sampleMarker, handle)",
].join("\r\n");
const source = inspectSource(snippet);
check(source.observations.map((item) => item.title).join("/") ===
  "Secret-like assignment/HTML insertion/Dynamic code evaluation/Route declaration", "Source categories");
check(source.observations.every((item, i) => item.location === `Line ${i + 1}`), "CRLF locations");
check(!/sampleMarker|apiKey|sampleView|router|handle|innerHTML|eval\(/.test(JSON.stringify(source)),
  "No snippet content echoed");
check(JSON.stringify(inspectSource(snippet.replaceAll("sampleMarker", "alternative"))) === JSON.stringify(source),
  "Source output independent of values");
check(inspectSource("document.write(text)\rdocument.writeln(text)").observations.length === 2,
  "Document HTML insertion");
check(inspectSource("token === value\nview.innerHTML == value\nview.textContent = text").observations.length === 0,
  "Skip equality and text writes");
check(inspectSource("app.route(name)\u2028\u2029new Function(text)").observations[1]?.location === "Line 3",
  "Unicode line endings");
check(inspectSource("eval(text) + eval(text)").observations.length === 1, "One category per line");
const repeated = "app.route(name)\n".repeat(MAX_OBSERVATIONS);
check(!inspectSource(repeated).truncated, "Exact observation boundary");
const overflow = inspectSource(repeated + snippet);
check(overflow.truncated && overflow.observations.length === MAX_OBSERVATIONS, "Observation cap");
check(inspectSource("token".padEnd(MAX_INPUT)).observations.length === 0, "Long source line");
check(inspectSource("eval(text)".padStart(MAX_INPUT, "\n")).observations.length === 1, "Many empty lines");
rejection(() => inspectSource("   \n"));
rejection(() => inspectSource("sampleMarker".padEnd(MAX_INPUT + 1)));

console.log("Offline JWT and source inspection tests passed.");
