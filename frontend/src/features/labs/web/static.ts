import { MAX_INPUT, MAX_OBSERVATIONS, type Inspection, type Observation } from "./types";

export const MAX_JWT_INPUT = 16_384;

function decodeSegment(segment: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Error();
  const base64 = segment.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(base64);
  // Reject non-zero padding bits even when the browser decoder accepts them.
  if (btoa(binary).replace(/=+$/, "") !== base64) throw new Error();
  return binary;
}

function decodeObject(segment: string): Record<string, unknown> {
  const bytes = Uint8Array.from(decodeSegment(segment), (char) => char.charCodeAt(0));
  const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error();
  return value as Record<string, unknown>;
}

export function inspectJwt(input: string): Inspection {
  if (input.length > MAX_JWT_INPUT) throw new Error("JWT input exceeds 16,384 characters.");
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  let hasSignature: boolean;
  try {
    const parts = input.trim().split(".");
    const [first, second, third] = parts;
    if (parts.length !== 3 || !first || !second || third === undefined) throw new Error();
    header = decodeObject(first);
    claims = decodeObject(second);
    hasSignature = third !== "";
    if (hasSignature) decodeSegment(third);
  } catch {
    // Decoder and JSON errors can contain parts of the original input.
    throw new Error("Expected a compact JWT with three base64url segments and JSON objects for header and payload.");
  }

  const algorithm = header.alg;
  const declared = typeof algorithm === "string" && algorithm.trim().length > 0;
  const unsigned = declared && algorithm.trim().toLowerCase() === "none";
  const hasExpiry = Object.hasOwn(claims, "exp");
  const numericExpiry = Number.isFinite(claims.exp);
  const fields = Object.keys(header).length;
  const claimCount = Object.keys(claims).length;
  return {
    summary: `Unverified JWT · ${fields} header field${fields === 1 ? "" : "s"} · ${claimCount} claim${claimCount === 1 ? "" : "s"}`,
    observations: [
      {
        location: "Header",
        level: !declared || unsigned ? "review" : "info",
        title: "Algorithm declaration",
        detail: !declared ? "Missing or malformed."
          : unsigned ? "Declares an unsigned token."
          : "Present. Algorithm support was not checked.",
      },
      {
        location: "Payload",
        level: numericExpiry ? "info" : "review",
        title: "Expiration claim",
        detail: numericExpiry ? "Numeric field present. Expiration was not checked."
          : hasExpiry ? "Expected a numeric field."
          : "Absent.",
      },
      {
        location: "Signature",
        level: hasSignature && !unsigned ? "info" : "review",
        title: "Signature segment",
        detail: hasSignature ? "Present but unverified. Do not trust these claims." : "Empty. Do not trust these claims.",
      },
    ],
    truncated: false,
  };
}

// One observation per category per line. Match only fixed syntax, never capture values.
const sourceRules: Array<Omit<Observation, "location"> & { pattern: RegExp }> = [
  {
    pattern: /\b(?:api[_-]?key|(?:access[_-]?|auth[_-]?|refresh[_-]?)?token|(?:client[_-]?)?secret|pass(?:word|wd)|private[_-]?key)\b["']?\s*(?:=(?![=>])|:)\s*\S/i,
    title: "Secret-like assignment",
    level: "review",
    detail: "Check whether this value belongs in protected configuration.",
  },
  {
    pattern: /\b(?:(?:inner|outer)HTML\s*\+?=(?!=)|document\s*\.\s*write(?:ln)?\s*\()/,
    title: "HTML insertion",
    level: "review",
    detail: "Check whether plain text rendering would suffice.",
  },
  {
    pattern: /\b(?:eval|Function)\s*\(/,
    title: "Dynamic code evaluation",
    level: "review",
    detail: "Check whether the operation needs to interpret code.",
  },
  {
    pattern: /\b(?:app|router)\s*\.\s*(?:route|get|post|put|delete|patch|options|head|all)\s*\(/,
    title: "Route declaration",
    level: "info",
    detail: "Review the intended access policy.",
  },
];

export function inspectSource(input: string): Inspection {
  if (input.length > MAX_INPUT) throw new Error("Source input exceeds 1,048,576 characters.");
  if (!input.trim()) throw new Error("Enter a source snippet.");
  const observations: Observation[] = [];
  // Walk line endings instead of allocating an array for up to a million lines.
  const endings = /\r\n|[\r\n\u2028\u2029]/g;
  let start = 0;
  let lineNumber = 1;
  let count = 0;
  while (start < input.length) {
    const end = endings.exec(input);
    const line = input.slice(start, end?.index);
    if (line) {
      for (const { pattern, title, level, detail } of sourceRules) {
        if (!pattern.test(line)) continue;
        count++;
        if (count <= MAX_OBSERVATIONS) {
          observations.push({ location: `Line ${lineNumber}`, title, level, detail });
        }
      }
    }
    if (!end) break;
    start = endings.lastIndex;
    lineNumber++;
  }
  return {
    summary: `${count} source pattern ${count === 1 ? "match" : "matches"} · Comments and strings can also match.`,
    observations,
    truncated: count > MAX_OBSERVATIONS,
  };
}
