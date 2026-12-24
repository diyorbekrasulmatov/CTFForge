/**
 * Safe plain-text / Markdown display helpers (QA-EF-03).
 *
 * CTFForge intentionally renders user-authored Findings, Notes, Hints, and Writeups
 * as escaped React text nodes (never via unescaped DOM HTML injection sinks).
 * If a rich Markdown renderer is ever introduced in the future, raw HTML must remain
 * disabled and any rendered link href must pass ``isSafeMarkdownHref``.
 */

const CONTROL_WHITESPACE_AND_NULL_RE = /[\u0000-\u001f\u007f\s]+/g;

export function toSafePlainTextDisplay(
  raw: string | null | undefined,
  emptyFallback = "",
): string {
  if (raw === null || raw === undefined || raw.length === 0) {
    return emptyFallback;
  }
  // Strip NUL bytes while preserving authored text, angle brackets, and code blocks verbatim
  // for safe escaped JSX text rendering.
  const withoutNulls = raw.includes("\u0000") ? raw.replace(/\u0000/g, "") : raw;
  return withoutNulls.length > 0 ? withoutNulls : emptyFallback;
}

export function isSafeMarkdownHref(rawHref: string | null | undefined): boolean {
  if (typeof rawHref !== "string") {
    return false;
  }
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.startsWith("//")) {
    return false;
  }
  const collapsed = trimmed.replace(CONTROL_WHITESPACE_AND_NULL_RE, "").toLowerCase();
  if (
    collapsed.startsWith("javascript:") ||
    collapsed.startsWith("vbscript:") ||
    collapsed.startsWith("data:") ||
    collapsed.startsWith("file:") ||
    collapsed.startsWith("blob:")
  ) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}
