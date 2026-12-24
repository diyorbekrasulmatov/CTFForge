# ADR 0002 · SQLite writes, publication and bounded outputs

**Decision date** 2026-12-15. Implemented for a single application process with one session factory, SQLite WAL and the inline job backend. Separate verification is required for other runtimes.

## Context

An authorization read can become stale during hashing, tool validation, file staging or analysis. SQLite may also reject a write upgrade if a competing writer has committed. A cached ORM row can disagree with committed ownership, archive state or pattern. Truncation and filename normalization can erase the syntax needed to recognize sensitive text.

## Decision

1. Finish slow work outside the writer transaction. For a SQLite mutation, acquire a fresh writer with a zero-row UPDATE before reading mutable state. Revalidate identity, role, resource scope and relevant policy under that writer. Keep the database update, timeline and audit in the same transaction. Use the existing blob publication lock for quota checks and publication.
2. Collect challenge identifiers, read their effective SQL state after flush and serialize registry publication across commit. Advance a process-local generation so stale readers cannot repair the registry with old rows. Rollback discards speculative operations. Application writes use the instrumented session factory. Raw SQL from other processes cannot update this registry.
3. Keep one owner for executor start, drain and restart. Serialize cancellation with launch and terminal commit. Never hold an SSE database checkout while waiting for the next event.
4. Validate resource metadata before expanding it. Use bounded streams, limit aggregate work and withhold incomplete sensitive output. Merge overlapping matches on original text before replacements. Check transformed representations too, including legacy filenames, exported fields and resampled previews. Consent for a report body does not authorize a revealing filename.

## Consequences

Short writes serialize on SQLite. Some ambiguous data becomes a generic mask or a blank preview. An unreadable confirmed value prevents export until the stored data or key configuration can be recovered. Existing owner/admin writeup editing and raw artifact permissions still apply. No schema, package, external service or deployment change is required.
