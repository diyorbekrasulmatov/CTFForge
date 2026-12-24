import { inspectHar, inspectHttp } from "./http";
import { MAX_INPUT, MAX_OBSERVATIONS, type Inspection, type Observation } from "./types";

function assert(condition: boolean, message: string) {
  if (!condition) throw new Error(message);
}

const marker = "neutral-fixture";
const request = {
  method: "GET",
  url: "https://neutral-fixture.invalid/resource",
  headers: [{ name: ":path", value: marker }, { name: "Cookie", value: `theme=${marker}` }],
};
const response = {
  status: 200,
  headers: [{ name: "Set-Cookie", value: `theme=${marker}` }],
  content: { text: marker },
};
function archive(...entries: unknown[]) {
  return JSON.stringify({ log: { version: "1.2", entries } });
}

function withheld(value: unknown) {
  assert(!JSON.stringify(value).includes(marker), "Capture content must stay private");
}

function has(result: Inspection, title: string, level: Observation["level"], part = "") {
  withheld(result);
  assert(result.observations.some(row => row.title === title && row.level === level && row.detail.includes(part)),
    `Missing expected observation for ${title}`);
}

function rejects(parser: (input: string) => Inspection, input: string) {
  try {
    parser(input);
  } catch (error) {
    assert(error instanceof Error && error.constructor === Error, "Return a controlled parser error");
    withheld(String(error));
    return;
  }
  throw new Error("Expected invalid input rejection");
}

function runHttpTests() {
  let passed = 0;
  {
    const raw = `GET /${marker} HTTP/1.1\r\nHost: ${marker}.invalid\r\nCookie: theme=${marker}\r\n`;
    const result = inspectHttp(raw + "\r\nHTTP/1.1 200 OK\r\nSet-Cookie: ignored=value");
    has(result, "Cookie", "info");
    assert(result.observations.every(row => row.level === "info"), "No response checks on request or body");
  }
  passed++;
  {
    const result = inspectHttp([
      `HTTP/2 200 ${marker}`, `Content-Security-Policy: default-src 'self'\nX-${marker}: ${marker}`,
      "Strict-Transport-Security: max-age=600", "X-Frame-Options: SAMEORIGIN",
      "X-Content-Type-Options: nosniff", "Set-Cookie: theme=light; Secure; httpOnly; SameSite=Lax",
      "set-cookie: font=large; SameSite=None", "SET-COOKIE: layout=full; Secure; Secure",
    ].join("\n"));
    has(result, "Content-Security-Policy", "present");
    has(result, "Strict-Transport-Security", "present");
    has(result, "X-Frame-Options", "present");
    has(result, "X-Content-Type-Options", "present");
    has(result, "Set-Cookie 1", "present");
    has(result, "Set-Cookie 2", "review", "SameSite=None without Secure");
    has(result, "Set-Cookie 3", "review", "Repeated");
  }
  passed++;
  {
    const result = inspectHttp("HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=0\n" +
      "X-Frame-Options: deny\nx-frame-options: sameorigin\nSet-Cookie: theme\n" +
      "Content-Security-Policy-Report-Only: default-src 'self'");
    has(result, "Content-Security-Policy", "review");
    has(result, "Strict-Transport-Security", "review", "positive");
    has(result, "X-Frame-Options", "review", "Repeated");
    has(result, "Set-Cookie 1", "review", "Malformed");
  }
  passed++;
  {
    const base = "HTTP/3 204\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Origin: ";
    has(inspectHttp(base + "*"), "CORS", "review", "conflicts");
    has(inspectHttp(base + "null"), "CORS", "review");
    has(inspectHttp(base + "*\naccess-control-allow-origin: *"), "CORS", "review", "Repeated");
    const origin = `https://${marker}.invalid`;
    has(inspectHttp(base + origin), "Vary", "info");
    const varied = inspectHttp(base + origin + "\nVary: Accept, origin");
    has(varied, "CORS", "info", "credentials enabled");
    assert(!varied.observations.some(row => row.title === "Vary"), "Recognize Vary lists");
  }
  passed++;
  {
    const result = inspectHar(archive({ request, response }, { request }, { request, response: { status: 0 } }));
    has(result, "Set-Cookie 1", "review", "HttpOnly absent");
    assert(result.observations.filter(row => row.title === "Response headers").length === 1, "Skip missing responses");
    assert(result.observations.some(row => row.location === "Entry 3 · request"), "Use indexed locations");
    const plain = inspectHar(archive({ request: { ...request, url: "http://example.invalid/" }, response }));
    assert(!plain.observations.some(row => row.title === "Strict-Transport-Security"), "Skip HSTS for cleartext");
  }
  passed++;
  {
    for (const input of ["", marker, "HTTP/1.1 999", "HTTP/1.1 200\n broken: text",
      "HTTP/1.1 200\nBad", "HTTP/1.1 200\nA: text\rB: text", "HTTP/1.1 200\nA: " + "a".repeat(16_384)]) {
      rejects(inspectHttp, input);
    }
    for (const input of ["", `{"${marker}":`, "null", "{}", archive(), archive({}), archive({ request: {} }),
      archive({ response: { headers: [{ name: marker, value: 0 }] } }),
      archive({ request: { headers: [{ name: "A", value: marker + "\nB: text" }] } })]) {
      rejects(inspectHar, input);
    }
    for (const parse of [inspectHttp, inspectHar]) rejects(parse, marker.repeat(Math.ceil(MAX_INPUT / marker.length)));
  }
  passed++;
  {
    const raw = inspectHttp("HTTP/1.1 200\n" + "A: value\n".repeat(257));
    assert(raw.truncated && raw.observations.length === 1, "Skip response checks after header cap");
    const many = inspectHar(archive(...Array(101).fill({ request: { headers: [] } })));
    assert(many.truncated && many.summary.includes("100 of 101"), "Archive cap disclosed");
    const cookies = inspectHttp("HTTP/2 200\n" + "Set-Cookie: theme=light\n".repeat(150));
    assert(cookies.truncated && cookies.observations.length === MAX_OBSERVATIONS, "Observation cap disclosed");
    const full = inspectHttp("GET / HTTP/1.1\n\n".padEnd(MAX_INPUT, "a"));
    assert(!full.truncated, "At-limit input accepted");
  }
  passed++;
  console.log(`HTTP and HAR unit tests passed: ${passed}/7`);
}

runHttpTests();
