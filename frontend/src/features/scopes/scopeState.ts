import type { ReviewScope } from "../../types/api";

export const TOOL_LABELS = {
  http_headers: "HTTP headers",
  pcap_summary: "PCAP summary",
} satisfies Record<ReviewScope["tools"][number], string>;

export type ScopeDraft = {
  target: string;
  tools: ReviewScope["tools"];
  minutes: string;
  confirmed: boolean;
};

export const EMPTY_DRAFT: ScopeDraft = {
  target: "",
  tools: [],
  minutes: "60",
  confirmed: false,
};

// Early feedback only. The server decides eligibility, including special-use addresses.
export function validTarget(value: string): boolean {
  if (!value || value.length > 45 || /[^a-fA-F0-9:.]/.test(value)) return false;
  if (value.includes(":")) {
    // Parse a bracketed literal locally, without resolving a host.
    try {
      const { hostname } = new URL(`http://[${value}]/`);
      return /^\[[23][a-f0-9]{3}:/.test(hostname) && !hostname.startsWith("[2002:");
    } catch {
      return false;
    }
  }
  const parts = value.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) {
    return false;
  }
  const a = Number(parts[0]);
  const b = Number(parts[1]);
  return a > 0 && a < 224 && a !== 10 && a !== 127 &&
    !(a === 100 && b >= 64 && b <= 127) &&
    !(a === 169 && b === 254) &&
    !(a === 172 && b >= 16 && b <= 31) &&
    !(a === 192 && b === 168) &&
    !(a === 198 && (b === 18 || b === 19));
}

export function validMinutes(value: string): boolean {
  return /^[1-9]\d{0,3}$/.test(value) && Number(value) <= 1440;
}

export function currentStatus(
  scope: Pick<ReviewScope, "status" | "expires_at" | "revoked_at">,
  now: number,
): ReviewScope["status"] {
  if (scope.revoked_at) return "revoked";
  if (scope.status !== "active") return scope.status;
  const expiry = Date.parse(scope.expires_at);
  if (!Number.isFinite(expiry)) return "unavailable";
  return expiry <= now ? "expired" : "active";
}
