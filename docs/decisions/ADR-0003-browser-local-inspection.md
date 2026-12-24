# ADR 0003 · Browser-local inspection and explicit evidence transfer

**Decision date** 2026-12-16

## Context

HTTP captures, source files and JWTs can contain credentials, private URLs and challenge data. The product plan requires offline inspection. The existing Findings workflow already checks sessions, challenge access, CSRF and redaction.

## Decision

Accept a bounded paste or local UTF-8 file in the Web Security Lab. Process it in browser memory using fixed rules without fetching resources, replaying requests, executing source or rendering markup. Return observations assembled from static labels, counts, entry positions and classifications. Avoid retaining raw input in React state, storage, logs, URLs or finding drafts. Discard obsolete file reads on clear, mode change, another import or unmount. Suppress native file navigation outside the drop target.

The lab makes no application requests while inspecting. Opening the preview fetches available challenges. Saving sends one visible, structured finding to the chosen challenge through the existing authenticated API. Leave the target unset until selected. Avoid automatic retries when a response is lost. The local session may already have committed the finding.

## Consequences

The 1 MiB input limit and smaller 16 KiB compact-token limit bound local work. Reports expose structure and omit raw values. Repeated or ambiguous headers may require manual review. Browser memory is managed by the runtime and secure erasure is not guaranteed. The browser clipboard, extensions, original files and operating system remain outside this boundary. No database migration, new package, provider or backend upload is needed.
