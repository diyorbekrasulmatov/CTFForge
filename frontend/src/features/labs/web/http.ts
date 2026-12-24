import { MAX_INPUT, MAX_OBSERVATIONS, type Inspection, type Observation } from "./types";

const MAX_ENTRIES = 100;
const MAX_HEADERS = 256;
const MAX_LINE = 16_384;
const TOKEN = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
const CONTROL = /[\x00-\x08\x0a-\x1f\x7f]/;
type Fields = Map<string, string[]>;
type Emit = (level: Observation["level"], title: string, detail: string) => void;

function checkInput(input: string) {
  if (input.length > MAX_INPUT) throw new Error("The capture exceeds the input limit.");
  if (!input.trim()) throw new Error("Enter a capture to inspect.");
}

function addField(fields: Fields, name: unknown, value: unknown) {
  if (typeof name !== "string" || typeof value !== "string" || name.length + value.length + 1 > MAX_LINE ||
      !TOKEN.test(name) || CONTROL.test(value)) {
    throw new Error("Invalid or oversized HTTP header.");
  }
  const key = name.toLowerCase();
  const values = fields.get(key) ?? [];
  values.push(value.trim());
  fields.set(key, values);
}

function inspectCookie(value: string, index: number, emit: Emit) {
  const title = `Set-Cookie ${index + 1}`;
  const [pair = "", ...attributes] = value.split(";");
  const equals = pair.indexOf("=");
  if (equals < 1 || !TOKEN.test(pair.slice(0, equals).trim())) {
    emit("review", title, "Malformed cookie pair. Attributes were skipped.");
    return;
  }
  const flags = new Map<string, string>();
  for (const attribute of attributes) {
    const [name = "", ...parts] = attribute.trim().toLowerCase().split("=");
    const key = name.trim();
    if (key !== "secure" && key !== "httponly" && key !== "samesite") continue;
    if (flags.has(key) || (key !== "samesite" && parts.length)) {
      emit("review", title, "Repeated or malformed cookie attributes. Check the original capture.");
      return;
    }
    flags.set(key, parts.join("=").trim());
  }
  const notes = [];
  const sameSite = flags.get("samesite");
  if (!flags.has("secure")) notes.push(sameSite === "none" ? "SameSite=None without Secure." : "Secure absent.");
  if (!flags.has("httponly")) notes.push("HttpOnly absent.");
  if (sameSite === undefined) notes.push("SameSite absent.");
  else if (!["none", "lax", "strict"].includes(sameSite)) notes.push("Invalid SameSite setting.");
  emit(notes.length ? "review" : "present", title,
    notes.join(" ") || "Secure, HttpOnly and an explicit SameSite setting are present.");
}

function inspectCors(fields: Fields, emit: Emit) {
  const origins = fields.get("access-control-allow-origin") ?? [];
  const credentials = fields.get("access-control-allow-credentials") ?? [];
  if (!origins.length && !credentials.length) return;
  const [origin] = origins;
  if (origins.length > 1 || credentials.length > 1) {
    emit("review", "CORS", "Repeated origin or credentials headers. Effective policy is unclear.");
    return;
  }
  if (credentials.length && credentials[0] !== "true") {
    emit("review", "CORS credentials", "Unrecognized credentials setting.");
  }
  if (origin === "*") {
    emit("review", "CORS", credentials[0] === "true"
      ? "Wildcard origin conflicts with credentialed browser access."
      : "Wildcard origin. Confirm that public access is intended.");
  } else if (origin === "null") {
    emit("review", "CORS", "Null origin allowed. Review the intended clients.");
  } else if (!origin || !/^https?:\/\/[^\s,/?#@]+$/i.test(origin)) {
    emit("review", "CORS", "Missing or unrecognized origin setting.");
  } else {
    emit("info", "CORS", credentials[0] === "true"
      ? "Specific origin with credentials enabled. Confirm the intended clients."
      : "Specific origin supplied. Its trust was not evaluated.");
    const varies = fields.get("vary")?.some(value => value.toLowerCase().split(",").some(
      token => token.trim() === "origin" || token.trim() === "*",
    ));
    if (!varies) emit("info", "Vary", "Check Vary on Origin if this response changes by origin.");
  }
}

function inspectResponse(fields: Fields, emit: Emit, plainHttp: boolean) {
  const policy = fields.get("content-security-policy");
  if (!policy?.some(Boolean)) {
    emit("review", "Content-Security-Policy", "No enforcing header observed. Review for documents.");
  } else {
    emit("present", "Content-Security-Policy", "An enforcing header is present. Directives were not validated.");
  }
  const checks: [string, (value: string) => boolean, string][] = [
    ["X-Content-Type-Options", value => value === "nosniff", "Check the nosniff setting."],
    ["X-Frame-Options", value => value === "deny" || value === "sameorigin",
      "Review framing policy for documents. CSP frame-ancestors may apply instead."],
  ];
  if (!plainHttp) {
    checks.push(["Strict-Transport-Security", value => {
      const ages = value.split(";").map(part => part.trim()).filter(part => /^max-age\b/.test(part));
      return ages.length === 1 && /^max-age\s*=\s*0*[1-9]\d*$/.test(ages[0] ?? "");
    }, "For HTTPS, check for a positive max-age."]);
  }
  for (const [title, valid, detail] of checks) {
    const values = fields.get(title.toLowerCase()) ?? [];
    if (values.length > 1) emit("review", title, "Repeated header. Confirm the effective setting.");
    else if (!values.length) emit("review", title, `Header absent. ${detail}`);
    else if (!valid((values[0] ?? "").toLowerCase())) emit("review", title, detail);
    else emit("present", title, "Expected setting observed.");
  }
  inspectCors(fields, emit);
  fields.get("set-cookie")?.forEach((value, index) => inspectCookie(value, index, emit));
}

function inspectSide(result: Inspection, location: string, request: boolean, count: number,
                     fields: Fields, plainHttp = false) {
  const emit: Emit = (level, title, detail) => {
    if (result.observations.length >= MAX_OBSERVATIONS) result.truncated = true;
    else result.observations.push({ location, level, title, detail });
  };
  if (count > MAX_HEADERS) {
    result.truncated = true;
    emit("review", "Header limit", "Too many headers. This message was skipped.");
    return;
  }
  emit("info", request ? "Request headers" : "Response headers", `${count} header fields. Values withheld.`);
  if (!request) inspectResponse(fields, emit, plainHttp);
  else if (fields.has("cookie")) emit("info", "Cookie", "Request cookies observed. Attributes require a response.");
}

/** Inspect exactly one header block. A body must never be mistaken for another message. */
export function inspectHttp(input: string): Inspection {
  checkInput(input);
  const [block = ""] = input.split(/\r?\n\r?\n/, 1);
  const [start = "", ...lines] = block.split(/\r?\n/, MAX_HEADERS + 3);
  if (lines.at(-1) === "") lines.pop();
  const [method = ""] = start.split(" ", 1);
  const request = TOKEN.test(method) && /^\S+ \S+ HTTP\/(?:1\.[01]|[23](?:\.0)?)$/.test(start);
  if (start.length > MAX_LINE || CONTROL.test(start) ||
      (!request && !/^HTTP\/(?:1\.[01]|[23](?:\.0)?) [1-5]\d\d(?: .*)?$/.test(start))) {
    throw new Error("Expected an HTTP request line or response status line.");
  }
  const fields: Fields = new Map();
  for (const line of lines.slice(0, MAX_HEADERS)) {
    const divider = line.indexOf(":");
    if (divider < 1) throw new Error("Malformed HTTP header line.");
    addField(fields, line.slice(0, divider), line.slice(divider + 1));
  }
  const summary = request ? "HTTP request" : "HTTP response";
  const result: Inspection = { summary, observations: [], truncated: false };
  inspectSide(result, summary, request, lines.length, fields);
  return result;
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid HAR structure.");
  return value as Record<string, unknown>;
}

export function inspectHar(input: string): Inspection {
  checkInput(input);
  let data: unknown;
  try {
    data = JSON.parse(input);
  } catch {
    throw new Error("Invalid HAR JSON. Check that the capture is complete.");
  }
  const { version, entries } = record(record(data).log);
  if (version !== "1.2" || !Array.isArray(entries) || !entries.length) {
    throw new Error("Expected a HAR 1.2 archive with at least one entry.");
  }
  const result: Inspection = { summary: "", observations: [], truncated: entries.length > MAX_ENTRIES };
  let inspected = 0;
  for (const raw of entries.slice(0, MAX_ENTRIES)) {
    const entry = record(raw);
    inspected++;
    const request = entry.request === undefined ? undefined : record(entry.request);
    const response = entry.response === undefined ? undefined : record(entry.response);
    const plainHttp = typeof request?.url === "string" && /^http:\/\//i.test(request.url);
    const unavailable = response?.status === 0;
    if (!request && (!response || unavailable)) throw new Error("HAR entry lacks a captured HTTP message.");
    for (const side of [request, response]) {
      if (!side || (side === response && unavailable)) continue;
      if (!Array.isArray(side.headers)) throw new Error("Expected a HAR header list.");
      const fields: Fields = new Map();
      for (const item of side.headers.slice(0, MAX_HEADERS)) {
        const { name, value } = record(item);
        // Browsers may include HTTP/2 and HTTP/3 pseudo-headers in HAR exports.
        if (typeof name === "string" && /^:(authority|method|scheme|path|status|protocol)$/.test(name)) {
          if (typeof value !== "string" || value.length > MAX_LINE || CONTROL.test(value)) {
            throw new Error("Invalid HAR pseudo-header.");
          }
          continue;
        }
        addField(fields, name, value);
      }
      const location = `Entry ${inspected} · ${side === request ? "request" : "response"}`;
      inspectSide(result, location, side === request, side.headers.length, fields, plainHttp);
    }
  }
  result.summary = `HAR 1.2 · ${inspected} of ${entries.length} entries processed`;
  return result;
}
