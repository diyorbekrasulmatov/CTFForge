import { isSafeMarkdownHref, toSafePlainTextDisplay } from "./safeTextRendering";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function runSafeTextRenderingTests(): void {
  let passed = 0;

  // 1. Raw HTML & script payloads remain inert plain-text strings without destructive mutation
  {
    const scriptPayload = "<script>alert(1)</script>";
    const imgPayload = "<img src=x onerror=alert(1)>";
    const fencedPayload = "```html\n<svg onload=alert(1)>\n<iframe src=\"javascript:alert(1)\"></iframe>\n```";
    const proseAngleBrackets = "Check header where offset < 0x100 && length > 0x20";

    assertEqual(toSafePlainTextDisplay(scriptPayload), scriptPayload, "script tag preserved as inert text");
    assertEqual(toSafePlainTextDisplay(imgPayload), imgPayload, "img onerror preserved as inert text");
    assertEqual(toSafePlainTextDisplay(fencedPayload), fencedPayload, "fenced code block preserved");
    assertEqual(toSafePlainTextDisplay(proseAngleBrackets), proseAngleBrackets, "comparison operators preserved");
    assertEqual(toSafePlainTextDisplay("a\u0000b"), "ab", "NUL byte stripped");
    assertEqual(toSafePlainTextDisplay(null, "(no hint content)"), "(no hint content)", "null uses fallback");
    assertEqual(toSafePlainTextDisplay("", "(no hint content)"), "(no hint content)", "empty uses fallback");
  }
  passed += 1;

  // 2. Unsafe Markdown link schemes rejected deterministically
  {
    for (const unsafeHref of [
      "javascript:alert(1)",
      "JAVASCRIPT:alert(document.cookie)",
      "java\nscript:alert(1)",
      "java\tscript:alert(1)",
      "java\u0000script:alert(1)",
      "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "blob:https://evil.example/123",
      "//evil.example/payload.js",
      "",
    ]) {
      assertEqual(isSafeMarkdownHref(unsafeHref), false, `unsafe scheme rejected: ${unsafeHref}`);
    }

    assertEqual(isSafeMarkdownHref("https://ctftime.org/event/1"), true, "https allowed");
    assertEqual(isSafeMarkdownHref("http://127.0.0.1:8000/docs"), true, "http allowed");
  }
  passed += 1;

  console.log(`safeTextRendering unit tests passed: ${passed}/${passed}`);
}

runSafeTextRenderingTests();
