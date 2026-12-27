# CTFForge REST API Reference (`/api/v1`)

> **Schema Source of Truth:** FastAPI OpenAPI schema (`/openapi.json` in `dev-local`/`test`; disabled in `prod`).  
> **Error Envelope:** All errors return `{"error": {"code": "<slug>", "message": "<text>", "details": <optional>}}`.

---

## Phase 1 Endpoints

### System
- `GET /api/v1/health` — Public liveness and database health check (`status`, `service`, `run_mode`, `job_backend`).

### Authentication & Sessions
- `POST /api/v1/auth/login` — Authenticate username/password (Argon2id), sets `HttpOnly`, `SameSite=Strict` session cookie, returns `{user, csrf_token}`. Subject to rate limiting (`429`).
- `POST /api/v1/auth/logout` — Revokes active session and clears cookie (CSRF-protected).
- `GET /api/v1/auth/me` — Returns current authenticated user profile.
- `GET /api/v1/auth/csrf` — Returns session-bound Synchronizer CSRF token (`X-CSRF-Token`).

### Users (Admin Only)
- `GET /api/v1/users` — Paginated list of platform users (`limit`, `offset`).
- `POST /api/v1/users` — Provision a new `admin` or `member` user (CSRF-protected).

### Settings
- `GET /api/v1/settings` — List non-secret settings (secret entries are omitted).
- `PUT /api/v1/settings` — Admin-only upsert of setting (`is_secret=true` encrypts with `MultiFernet` and omits plaintext).

### Audit Log (Admin Only)
- `GET /api/v1/audit` — Paginated list of secret-scrubbed audit events (`limit`, `offset`, optional `action`, `actor_user_id`, `target_type`, `created_after`, `created_before` filters; includes `actor_username`).

---

## Phase 2 Endpoints

### Challenges & Hints
- `GET /api/v1/challenges` — Filterable paginated list (`category`, `status`, `difficulty`, `tag`, `q`, `include_archived`).
- `POST /api/v1/challenges` — Create challenge with tags and inert `remote_info`.
- `GET /api/v1/challenges/{challenge_id}` — Fetch single challenge summary.
- `PATCH /api/v1/challenges/{challenge_id}` — Update challenge fields, status, or tags.
- `POST /api/v1/challenges/{challenge_id}/archive` — Archive challenge.
- `GET /api/v1/challenges/{challenge_id}/hints` / `POST` / `PATCH /{hint_id}` — Manage challenge hints.

### Secure Uploads & Hex Inspection
- `GET /api/v1/challenges/{challenge_id}/files` — List uploaded challenge artifacts and hashes.
- `POST /api/v1/challenges/{challenge_id}/files` — Multipart streaming upload (`50 MB` per file, `200 MB` per challenge, sanitized filename, `libmagic` inspection, SHA-256 content-addressed storage).
- `GET /api/v1/challenges/{challenge_id}/files/{file_id}/hex` — Offset-preserving flag-redacted paginated hex/ASCII slice (`offset`, `limit <= 4096`, `Cache-Control: no-store`).
- `GET /api/v1/challenges/{challenge_id}/files/{file_id}/download` — Authenticated attachment download with redacted `Content-Disposition`, `Cache-Control: no-store`, and `file.downloaded` audit logging.
- `DELETE /api/v1/challenges/{challenge_id}/files/{file_id}` — Safe challenge artifact deletion (`409` on archived challenges or active jobs, shared-blob reference cleanup).

### Encrypted Flags & Timeline
- `GET /api/v1/challenges/{challenge_id}/flags` — List masked flags (`value_masked` only).
- `POST /api/v1/challenges/{challenge_id}/flags` — Encrypt via `MultiFernet` and store flag/candidate.
- `PATCH /api/v1/challenges/{challenge_id}/flags/{flag_id}` — Confirm or reject flag.
- `GET /api/v1/challenges/{challenge_id}/flags/{flag_id}/reveal` — Explicit decrypted flag reveal (audited).
- `GET /api/v1/challenges/{challenge_id}/timeline` — Chronological challenge timeline events.

---

## Phase 3 Endpoints

### Tools & Jobs
- `GET /api/v1/tools` — List the 11 allowlisted tools with version, parameter JSON schema and verified status. `state` is `ready` (its version command ran under the enforced policy), `sandbox_unavailable`, `probe_failed` or `not_installed`; `state_detail` explains how to fix anything that is not ready; `last_succeeded_at` is the latest successful job the caller may see, or `null`.
- `POST /api/v1/challenges/{challenge_id}/jobs` — Validate `tool_id` + typed `params` (no raw commands) and submit background job.
- `GET /api/v1/challenges/{challenge_id}/jobs` — List jobs for a challenge.
- `GET /api/v1/jobs` — Paginated list of recent jobs across authorized challenges (`status`, `tool_id`, `challenge_id`, `limit`, `offset`).
- `GET /api/v1/jobs/{job_id}` — Fetch single job with status, exit code, output previews, truncation flag, and artifacts.
- `GET /api/v1/jobs/{job_id}/artifacts/{artifact_id}/download` — Authenticated `JobArtifact` attachment download (`Cache-Control: no-store`, `job_artifact.downloaded` audit logging).
- `POST /api/v1/jobs/{job_id}/cancel` — Cancel queued/running job and terminate its process group.
- `POST /api/v1/jobs/{job_id}/rerun` — Rerun an existing job's validated tool and parameters.
- `GET /api/v1/jobs/{job_id}/stream` — Server-Sent Events (`text/event-stream`) stream of job status and output chunks.

---

## Phase 4 Endpoints

### Intelligent File Analyzer
- `POST /api/v1/challenges/{challenge_id}/files/{file_id}/analyze` — Trigger deterministic file analysis (hashes, magic/extension mismatch, Shannon block entropy, ASCII/UTF-16LE strings & IOCs, Pillow + ExifTool + Binwalk metadata, embedded signatures & trailing data, non-extracting archive safety inspection, notable badges, ranked category suggestions, and auto-registered encrypted flag candidates).
- `GET /api/v1/challenges/{challenge_id}/files/{file_id}/analysis` — Retrieve latest `AnalysisRun` and structured `AnalysisResult` sections.

---

## Phase 5 Endpoints

### Findings, Notes, Writeups & Reports
- `GET` / `POST /api/v1/challenges/{challenge_id}/findings` & `PATCH` / `DELETE /{finding_id}` — Manage structured findings.
- `GET` / `POST /api/v1/challenges/{challenge_id}/notes` & `PATCH` / `DELETE /{note_id}` — Manage Markdown notes.
- `GET` / `PUT /api/v1/challenges/{challenge_id}/writeup` — Get latest or save versioned challenge writeup.
- `POST /api/v1/challenges/{challenge_id}/report/export` — Generate Markdown report (excludes plaintext flags unless `include_flag=true`, which logs an audit event).
- `GET /api/v1/reports/export-solved` — Combined Markdown report across solved challenges (`include_flag=false` default).
- `GET /api/v1/dashboard/summary` — Live counts and recent challenges/jobs/findings for Mission Control Dashboard. `tools_available` counts installed binaries; `tools_runnable` counts those the current sandbox status allows to launch; `sandbox_active` reports the sandbox probe.

---

## Phase 6a Endpoints

### Clean-Room Cryptography Lab
- `GET /api/v1/crypto/catalog` — Lists Crypto Lab engines, supported recipe operations, limitations, and DES obsolete warning.
- `POST /api/v1/crypto/autosolve` — Bounded beam search (`max_length=8192`, `24` expanded / `96` visited states, `2.0s` cooperative inter-step budget) across encodings, classical ciphers, and single-byte XOR; enforces challenge RBAC when `challenge_id` is supplied without holding a DB session during CPU search and clearly distinguishes verified flag regex matches from unverified heuristics.
- `POST /api/v1/crypto/recipe` — Deterministic multi-step codec/transform pipeline with per-step entropy and output previews.
- `POST /api/v1/crypto/frequency` — Shannon entropy, Index of Coincidence, English $\chi^2$, letter frequencies, n-grams, and candidate polyalphabetic key lengths.
- `POST /api/v1/crypto/classical` — Caesar, Atbash, Affine, Vigenère (including IoC/$\chi^2$ key recovery), Rail Fence, Substitution, Morse, and Baconian ciphers (brute-force/break modes capped at `16,384` chars with `1,024`-char prefix scoring and full output transform).
- `POST /api/v1/crypto/xor` — Single-byte sweep (`512`-char UI preview, bounded prefix scoring), repeating-key XOR Hamming breaker (`<= 8,192` decoded bytes), repeating-key apply, and interactive crib-dragging (`<= 8,192` decoded bytes, crib `<= 256` bytes).
- `POST /api/v1/crypto/symmetric` — AES (`ECB`, `CBC`, `CTR`, `GCM`), ChaCha20, ECB block-repetition detector, and legacy DES (`ECB`/`CBC`, explicitly labelled obsolete).
- `POST /api/v1/crypto/rsa` — Textbook RSA inspect/decrypt plus Small-$e$ root, Fermat factorization, Trial Division/Pollard $\rho$, Wiener continued-fraction, Common Modulus, and Håstad CRT Broadcast attacks (`<= 8,192`-bit bounds, prime-power $\phi(n)$ accuracy, separate `factored` vs verified `decryption_verified` / `succeeded` states).
- `POST /api/v1/crypto/padding-oracle` — Controlled offline local AES-CBC PKCS#7 padding oracle simulator (strictly in-memory, max 8 blocks).
- `POST /api/v1/crypto/hash` — Hash format identification (with ambiguity notes) and local digest calculation.
- `GET /api/v1/crypto/challenges/{challenge_id}/files/{file_id}/load` — Safely load up to 32 KB of a challenge artifact into Crypto Lab (UTF-8, hex, and Base64).

---

## Phase 6b Endpoints

### Clean-Room Forensics & Steganography Lab
- `GET /api/v1/forensics/catalog` — Lists Phase 6b modules, active resource limits, Python/CLI tool availability (`file`, `strings`, `exiftool`, `binwalk`, `tshark`, `scipy`, `zstandard`), and explicit cooperative monotonic budget vs. hard subprocess timeout semantics.
- `GET /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/overview` — Structural header triage, magic/extension mismatch, block entropy, bounded Pillow metadata (`<= 64` keys / `16 KiB`), and sanitized ExifTool inspection.
- `GET /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/hex` — Offset-preserving flag-redacted hex/ASCII slice (`offset`, `limit <= 4096`, `+/- 1024`-byte boundary lookaround).
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/strings` — Bounded (`<= 4 MiB`, cooperative `1.5s` budget) ASCII/UTF-16LE/UTF-16BE strings extraction with post-redaction `query` filtering.
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/carve` — Embedded magic/EOF signature scan (`<= 16 MiB`, max `64` candidates) and bounded (`<= 16 MiB`) flag-scrubbed slice preview or promotion to child `ChallengeFile`.
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/archive` — Non-extracting archive inspection and controlled depth-`1` streaming extraction (`ZIP`, `TAR.*`, `GZ`, `BZ2`, `XZ`, `ZST`; `<= 32` files, `<= 16 MiB`/entry, `<= 64 MiB` total, `<= 100:1` ratio, `32 MiB` XZ/Zstd decompression memory cap, shared `200 MB` challenge quota; `7z`/`RAR` return HTTP `422`).
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/image` — PNG chunk/CRC validator, non-destructive IHDR dimension repair preview (`<= 500,000` CRC checks / `1.0s` cooperative budget), channel/bit-plane (`0..7`) ephemeral `no-store` PNG viewer, LSB bitstream extractor (`<= 16 KiB`), indexed palette inspector, and GIF frame splitter (`<= 32` frames).
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/audio` — RIFF/WAVE PCM/IEEE-float header & `INFO` inspector, channel waveform envelope, bounded integer-PCM LSB extractor (`<= 16 KiB`), and ephemeral `800x320` `no-store` STFT spectrogram PNG (`<= 25 MiB`, `<= 60s` window; unsupported codecs return HTTP `422`).
- `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/pcap` — Offline pure-Python PCAP/PCAPNG summary (protocols, conversations, DNS, HTTP, TLS SNI) and bounded TCP/UDP stream payload assembler (`<= 25 MiB`, `<= 10,000` packets, `<= 256` streams, cooperative `1.5s` budget).
