# CTFForge Security Architecture & Threat Model

Scope records authorize offline review. Network jobs are disabled.

## Local security invariants through R13

- Reauthorize delayed work with the original actor and an active session. Upload or promotion may have committed before automatic analysis is denied. Reload the file list before retrying. Archive history uses current challenge rules even when those rules are absent from the active logging registry.
- Audited downloads check file identity, ownership and current filename policy after resolving the blob. An explicit report checks the rendered challenges and confirmed rows before audit commit. These checks apply at authorization time. Bytes already delivered cannot be revoked.
- Inline cancellation serializes successful database commit and notification with the launch guard. Only committed cancellations signal the worker.

- The single-process boundary is explicit in [ADR 0002](decisions/ADR-0002-local-writer-and-redaction-boundaries.md). After slow work recheck active authorization and mutable policy before publication. A writer reservation must never silently roll back a caller's work.
- Match original text before cleanup, slicing or substitution. Recheck stored masks and transformed display names under the current challenge rule. A redaction sentinel cannot authorize an arbitrary prefix. Discard ambiguous trailing content when input ends unexpectedly. Candidate discovery is bounded and can omit results.
- Bound archive metadata, decompression and concatenated frames before returning derived content. Inspection and extraction share stream readers. Reject unsafe aliases and unsupported layouts. A parser deadline is cooperative and cannot interrupt a running native call.
- Preview checks cover supported packed-bit interpretations of source and output with an aggregate deadline. A withheld preview can reflect a time limit. This does not perform OCR or guarantee detection of arbitrary image encodings. Raw artifact downloads retain their existing access policy.
- Default Markdown checks all confirmed values for the challenge, including short values. An unreadable value or more than 1,024 confirmations prevents export with HTTP 409. Exceeding the field match or remaining scan budget masks the field. The per-export opt-in permits plaintext in that body only. The writeup editor retains its documented plaintext storage policy.
- No production sign-off is implied. This threat model reflects the single-process SQLite/inline local runtime.

> **Baseline:** Phase 1 Security Core (updated incrementally as new attack surfaces are added)

---

## 1. Threat Model & Mitigations

| Threat | Mitigation Implemented / Planned | Phase |
|---|---|---|
| **Session theft / weak cookies** | 256-bit random tokens (`secrets.token_urlsafe(32)`), stored strictly as SHA-256 hashes in `sessions`; `HttpOnly`, `SameSite=Strict`, `Secure` (prod) cookies | Phase 1 |
| **Credential stuffing / brute force** | Argon2id (`time_cost=3, memory_cost=65536, parallelism=2`); no public signup; sliding-window per-IP & per-username login rate limiter (`429`) | Phase 1 |
| **CSRF attacks** | Coherent **Synchronizer Token Pattern**: session-bound HMAC-SHA256 `X-CSRF-Token` verified on all state-changing routes + strict `Origin`/`Referer` allowlist | Phase 1 |
| **Secret & API key exposure** | `MultiFernet` encryption at rest (`VaultCipher`); secret settings omitted from `GET /api/v1/settings`; recursive secret scrubbing in logs & `audit_log`; `gen-secrets.sh` writes `.env` `0600` without printing values or overwriting | Phase 1 |
| **Unsafe production boot** | `Settings.validate_runtime_security()` fails closed in `prod` if secrets are placeholders, `DEBUG=true`, `ALLOW_HOST_EXECUTION=true`, `AUTH_ENABLED=false`, `COOKIE_SECURE=false`, or SQLite is configured | Phase 1 |
| **Malicious uploads & path traversal** | Streaming 50 MB/file & 200 MB/challenge caps, filename sanitization, SHA-256 content-addressed blobs outside web root, magic-type inspection, symlink rejection | Phase 2 |
| **Command & option injection** | AST-enforced boundary confining `subprocess` strictly to `runner/executor.py` (`shell=False`, typed allowlists, no free-form args, isolated workdir, rlimits, process-group `SIGKILL`) | Phase 3 |
| **Zip bombs / Zip-slip / Parser DoS** | Non-extracting header/entry/symlink/ratio checks in analyzer (`>100:1` ratio flagged) and bounded decompression with cooperative time limits. This Python parsing runs inside the API process, not in the sandbox (see §2.1) | Phase 4 |
| **Flag leakage in reports/logs** | Flags encrypted via `MultiFernet`, masked in list APIs, excluded from Markdown writeups by default unless explicitly opted in (`include_flag=true`); saved `writeups` narrative fields stored unredacted in plaintext in the database (owner/admin-only, `Cache-Control: no-store`; see §5) | Phase 2–5 / Phase 8 |
| **SSRF / DNS rebinding / unauthorized scans** | Scope validation + IP pinning + loopback/link-local/metadata blocking in `worker-net` | Phase 7 |
| **AI data leakage / prompt injection** | Single-use payload-hash-bound consent token (`ai_consent_log`), automatic redaction, human proposal review gate | Phase 8 |

---

## 2. Verified Runtime Scope & Single-Process Boundaries (`H6-NEW-06`)

### Verified & Supported Runtime Modes Today
- **`dev-local` (single-process FastAPI + SQLite + `InlineJobBackend`):** Run as one `uvicorn` API worker process (`--workers 1`, default in `scripts/start-dev.sh` and `Makefile`) with in-process job execution, SQLite WAL storage, and in-memory live SSE streaming.
- **`test`:** Ephemeral SQLite + `InlineJobBackend` automated `pytest` verification.

### 2.1 In-process Python parsing

Only the 11 external tools run in the `bwrap` + `seccomp-BPF` sandbox. Automatic triage and the Python lab engines (archive, image, audio and PCAP parsing, including Pillow, NumPy and SciPy) run inside the API process as your user.

- A bug in one of those libraries that a crafted file can trigger would affect the CTFForge process itself. It could crash the app or, for a memory-safety bug, act with your user's permissions.
- Size, ratio, pixel and time limits reduce the risk. The time limits are cooperative, so they cannot interrupt a native call that is already running.
- For files you believe are hostile, run CTFForge in a disposable virtual machine or under a separate OS account.

Moving these parsers into a separate sandboxed process is a larger design change and is not part of v0.2.0.

### Unsupported / Unverified Multi-Worker & Distributed Paths
Running multiple FastAPI worker processes (`--workers > 1`), enabling `JOB_BACKEND=rq` (`worker/main.py`), or deploying the `compose.yaml` / `compose.prod.yaml` PostgreSQL + Redis + Caddy stack is **not currently supported or runtime-verified** due to the following architectural boundaries:
1. **Process-local custom regex registry (`backend/app/core/logging.py`):** Active custom flag regexes and global (`64`) / per-user (`16`) capacity counters reside in process-local memory synchronized via SQLAlchemy session commit hooks (`backend/app/db/session.py`) and startup DB reconciliation. Mutations in one OS worker process are not propagated to other API workers or external RQ worker processes.
2. **Process-local SSE `JobEventBus` (`backend/app/jobs/backend.py`):** Live job stream events are held in per-process memory queues; an external `worker/main.py` RQ process cannot deliver live output chunks to subscribers connected to the API process.
3. **One-shot RQ worker cancellation check (`backend/worker/main.py`):** `run_job_task` checks Redis key `ctfforge:cancel:{job_id}` once before invoking `execute_persisted_job` and does not poll Redis mid-flight for active cancel signals during long-running tool execution.
4. **PostgreSQL & Redis/RQ runtime parity:** Production PostgreSQL and Redis/RQ worker deployments have not been integration-tested locally.

### Prerequisites Before Multi-Worker / RQ Enablement
Before running multi-worker API instances or external `RQJobBackend` workers safely, implement and verify:
- Cross-process custom regex synchronization/invalidation and DB-backed or Redis-coordinated quota accounting.
- Redis Pub/Sub (or Streams) backing `JobEventBus` for live SSE across API and worker OS processes.
- Periodic Redis `ctfforge:cancel:{job_id}` polling wired into `worker/main.py`'s `cancel_check` hook.
- End-to-end concurrency and failure-mode tests against live PostgreSQL, Redis, and RQ worker containers.

### Runtime Startup Warning Guard & Detection Boundary (`H7-NEW-04` / `H8-NEW-04`)
At startup, `Settings.get_unsupported_runtime_warnings()` / `create_app()`, `create_job_backend()`, and `worker.main` emit explicit `RuntimeWarning` and structured log warnings when `CTFFORGE_JOB_BACKEND=rq`, multi-worker environment variables (`WEB_CONCURRENCY` / `UVICORN_WORKERS > 1`), or CLI multi-worker flags (`--workers > 1`, `-w > 1`, `-w<N>` for direct, `python -m uvicorn`/`gunicorn`, and `__main__.py` invocations) are detected. Note that programmatic `uvicorn.run(..., workers=N)` or external process supervisors launching multiple independent single-worker processes cannot be reliably detected solely from process-local startup inspection.

---

## 3. Hardened Metadata, ExifTool Job & Quota Policy (`H8-NEW-01`–`H10-NEW-04`)
- **ExifTool Metadata, Warning/Error & Group Sanitization (`H8-NEW-01`, `H9-NEW-03`, `H10-NEW-04`):** `execute_persisted_job` (`backend/app/jobs/backend.py`), SSE replay (`backend/app/api/v1/jobs.py`), and File Analyzer (`backend/engines/file_analyzer/analyzer.py`) sanitize ExifTool outputs through `_redact_untrusted_structure`, `sanitize_exiftool_stdout`, `sanitize_exiftool_text_line`, and `sanitize_exiftool_stderr`. Table output restricts `[Group]` tokens to an explicit ExifTool family-0 allowlist (`_SAFE_EXIFTOOL_FAMILY0_GROUPS`). `Warning`/`Error` diagnostic values and ExifTool stderr use a fail-closed exact static allowlist (`_SAFE_EXIFTOOL_DIAGNOSTICS`, withholding interpolated/unrecognized messages such as PNG `zTXt` `Error inflating <keyword>`, XML/XMP tag echoes, and unclosed flag prefixes via `EXIFTOOL_STDERR_WITHHELD_NOTICE`), recursively sanitize nested dicts/lists under `Warning`/`Error`, and fail closed on unrecognized groups or truncated/malformed output.
- **Owner-Based Quotas vs. Separated Redaction Safety (`H8-NEW-02`–`H10-NEW-03`):**
  - **Quota Admission:** Non-archived active custom flag patterns are capped at `64` distinct global patterns and `16` distinct patterns per non-admin owner (`Challenge.created_by`), regardless of which admin or member performs an update (`is_challenge_owner_admin`), and non-PATCH `Challenge` status transitions (`file` uploads, `flag` solve confirmations) propagate persisted owner admin status through `session.info["_pending_flag_regex_ops"]` so valid admin challenges beyond `16` are never demoted. Admin-owned challenges are exempt from the per-user cap up to the `64` global ceiling; ownerless challenges (`created_by=None`) fail closed into a shared non-admin bucket (`_OWNERLESS_BUCKET`, max `16`). Flag confirmations with `mark_challenge_solved=True` on `"archived"` challenges return HTTP `400`.
  - **Persisted Redaction Separation & Degraded Mode:** Quota admission rejects invalid/over-quota writes, while already-persisted over-quota per-user rows encountered during two-pass startup/worker reconciliation (`reconcile_custom_flag_regexes`), direct ORM commits, or lazy reads (`enforce_limit=False`) are tracked in `_LEGACY_CHALLENGE_PATTERNS` / `_LEGACY_PATTERN_CHALLENGES` and covered without double evaluation via a disjoint bounded fallback pool (`MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS = 32`). Shared active+legacy patterns seamlessly fall back into `_LEGACY_OVERQUOTA_PATTERNS` when the final active reference unregisters (or engage degraded mode if full), and idempotent lazy reads on already-covered legacy challenges never falsely trip degraded mode at global capacity `64`. If persisted distinct patterns exceed the global `64` or bounded legacy `32` capacity, fail-closed log redaction (`_LOG_REDACTION_DEGRADED`, returning `_DEGRADED_LOG_REDACTION_NOTICE` on log/audit strings) activates with a metadata-free warning until clean reconciliation restores bounded capacity.

---

## 4. Single-Resource Foreign-UUID Authorization Policy (`QA-C-06` / `QA-J-03`)

- **Adopted Contract:** Authenticated cross-user single-resource endpoints enforced via `get_challenge_or_404` (`backend/app/services/challenges.py`) — including all `/api/v1/challenges/{challenge_id}*`, `/api/v1/forensics/challenges/{challenge_id}*`, `/api/v1/crypto/challenges/{challenge_id}*`, and single-job routes (`/api/v1/jobs/{job_id}*` in `backend/app/api/v1/jobs.py`) — intentionally return **explicit HTTP `403 Forbidden`** (`code="forbidden"`, `detail="Not authorized to access this challenge"`) for existing foreign resources owned by another user, and **HTTP `404 Not Found`** for nonexistent UUIDs.
- **Unauthenticated Parity:** Unauthenticated requests to both foreign existing UUIDs and nonexistent UUIDs return uniform **HTTP `401 Unauthorized`** before any DB existence check is reachable.
- **Security Rationale & Accepted-Risk Boundaries:**
  1. All resource primary keys (`challenges.id`, `jobs.id`, `challenge_files.id`, `job_artifacts.id`, `flags.id`) are randomly generated **UUIDv4 (`122` bits of CSPRNG entropy)** with zero sequential enumeration surface and zero challenge/job content disclosed in `403` error payloads.
  2. Authenticated RBAC `403` (`code="forbidden"`) preserves clean diagnostic and client distinction from CSRF `403` (`code="csrf_invalid"`) across the `35+` existing RBAC regression tests (`QA-A-03` / `QA-L-05`).
  3. Formal closure of `QA-C-06` and `QA-J-03` remains pending the final independent security audit (`Gemini 4 Argon / XHigh`).

---

## 5. Plaintext Writeup Narrative Storage & Redacted Export Policy (`QA-K-01` / `QA-K-02`)

- **Plaintext Database Storage Model (`writeups` table):** Unlike `flags.value_encrypted` and `settings.value_encrypted` secret values (which are encrypted at rest via `VaultCipher` / `MultiFernet`), user-authored writeup records (`writeups.title`, `writeups.content_markdown`, `writeups.lessons_learned`) are intentionally stored **unredacted in plaintext in the database** so operators can edit, draft, and review their own full investigation narratives without irreversible token stripping at save time.
- **Access Control & Caching Boundary:**
  1. Direct writeup reads and writes (`GET/PUT /api/v1/challenges/{challenge_id}/writeup`) are strictly scoped to the challenge owner and `admin` role via `get_challenge_or_404` and served with `Cache-Control: no-store`.
  2. Both the Challenge Workspace **Writeup** editor (`ChallengeWorkspaceView.tsx`) and the **Writeup & Report Center** (`ReportsView.tsx`) prominently disclose that saved writeup fields are stored unredacted in plaintext in the database and advise storing confirmed raw flag secrets in the encrypted **Flags** vault rather than pasting unredacted secrets into narrative drafts when database-at-rest encryption is required.
- **Default Export Redaction (`QA-K-02`):** Generated and downloaded Markdown exports (`POST /api/v1/challenges/{challenge_id}/report/export` and `GET /api/v1/reports/export-solved`) scrub default flag patterns, the challenge's custom `flag_format_regex`, and stored confirmed plaintext flag values across `title`, `content_markdown`, `lessons_learned`, generated Markdown, and timeline/finding sections by default (`include_flag=false`), requiring explicit per-export opt-in (`include_flag=true`, audited as `report.exported_with_flag` or `report.exported_solved_with_flag` and served with `Cache-Control: no-store`).

---

## 6. Archived-Challenge Read-Only Artifact & Job Execution Policy (`QA-D-03` / `NEW-AUDIT-03`)

- **Blocked Mutations & Tool Executions (`HTTP 409 Conflict`):** While a challenge is in `"archived"` status (`Challenge.status == "archived"`), the backend enforces a uniform **`HTTP 409 Conflict`** across all artifact-mutating and background-tool-spawning endpoints (checked immediately after `get_challenge_or_404` so `401` unauthenticated, `403` foreign-resource RBAC, and `404` missing-UUID precedence remain intact):
  - `POST /api/v1/challenges/{challenge_id}/files` (artifact upload)
  - `DELETE /api/v1/challenges/{challenge_id}/files/{file_id}` (artifact deletion)
  - `POST /api/v1/challenges/{challenge_id}/files/{file_id}/analyze` (artifact re-analysis)
  - `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/archive` with `mode="extract"` (archive child promotion)
  - `POST /api/v1/forensics/challenges/{challenge_id}/files/{file_id}/carve` with `promote_to_challenge_file=true` (carved slice child promotion)
  - `POST /api/v1/challenges/{challenge_id}/jobs` (allowlisted background job submission)
  - `POST /api/v1/jobs/{job_id}/rerun` (historical background job rerun)
- **Permitted Read-Only Inspection & Lifecycle Recovery:**
  - Read-only artifact listings/downloads/hex/analysis views, historical job listings/details/SSE output replay/produced-artifact downloads (`GET /api/v1/challenges/{challenge_id}/jobs`, `GET /api/v1/jobs`, `GET /api/v1/jobs/{job_id}`, `GET /api/v1/jobs/{job_id}/artifacts/{artifact_id}/download`, `GET /api/v1/jobs/{job_id}/stream`), active-job cancellation (`POST /api/v1/jobs/{job_id}/cancel`), non-promoting Forensics & Crypto Lab inspections, and candidate flag vaulting with `mark_challenge_solved=false` (`H8-NEW-02`; `mark_challenge_solved=true` returns `HTTP 400`) remain available on archived challenges.
  - Challenge Workspace, Global Jobs History, and Forensics Lab UI controls disable blocked upload, child-promotion, archive-extraction, tool-launch, and job-rerun actions with an explicit archived read-only notice until the challenge is unarchived via `PATCH /api/v1/challenges/{challenge_id}` (setting `status` back to `"new"`, `"investigating"`, or `"solved"`).

---

## 7. Loopback Passwordless Local Mode (`./ctfforge` vs `--auth`)

- **Default Local Launcher (`./ctfforge`):** Starts single-process `dev-local` on `127.0.0.1:8080` with `CTFFORGE_AUTH_ENABLED=false` (process environment override only; `.env` on disk is never modified) so opening the browser lands directly on Mission Control Overview without a login screen. Pass `./ctfforge --auth` (or `--authenticated` / `--dev`) for username/password authentication.
- **Loopback Auto-Session Bootstrap (No Auth/CSRF Bypass):** Instead of bypassing `SessionRecord`, `AuthContext`, or Synchronizer CSRF, `POST /api/v1/auth/local-session` (mounted *only* when `auth_enabled=false`) issues a standard `HttpOnly; SameSite=Strict` session cookie (`"L"`-prefixed ephemeral HMAC token hash, `[local-passwordless]` UA marker, max 12h TTL) and HMAC `X-CSRF-Token` for the sole active local administrator (preserving existing admin ID, password hash, ownership, and audit trail; never escalating a `member`).
- **Fail-Closed Runtime & Request Guards:** `Settings.validate_runtime_security()` refuses `auth_enabled=false` in `RunMode.PROD`, `RunMode.DEV_DOCKER`, `JobBackendType.RQ`, non-SQLite DBs, non-loopback `api_host`, non-loopback/wildcard `allowed_origins`, `cookie_secure=true`, `debug=true`, or multi-worker settings. `local_request_allowed()` rejects non-loopback client IPs, invalid/rebound `Host` headers, disallowed `Origin`/`Referer`, `Sec-Fetch-Site: cross-site|same-site` (including multi-header bypasses), and `Forwarded`/`X-Forwarded-*`/`X-Real-IP` proxy headers. `GET /api/v1/auth/me` never mints a session.
- **Transition Revocation & Threat Boundary:** Starting with `auth_enabled=true` (`--auth`) immediately revokes all active passwordless sessions in SQL (`"L%"` / `"[local-passwordless]%"`), unmounts `/api/v1/auth/local-session`, and preserves standard Argon2id login (sanitizing spoofed `[local-passwordless]` User-Agents). **Accepted boundary:** On a single-user workstation running `./ctfforge`, any local process under the same OS UID can already read `.env` (`0600`) and `data/ctfforge.db` (`0600`) and request `POST http://127.0.0.1:8080/api/v1/auth/local-session`.

---

## 8. Structured Single-Turn AI Assistance & Privacy-Aware Providers

- **Consent-Bound & Single-Turn (`ADR-0002`):** Structured AI triage (`/api/v1/challenges/{id}/assistant/structured/*`) uses canonical SHA-256 payload-digest-bound single-use `AIConsent` tokens (5-minute TTL) and marks `consent.consumed_at` + commits + releases the SQLite writer lock *before* invoking any provider, then re-acquires `get_write_context` and re-verifies actor, session, challenge access, provider status, and unchanged context before storing `AIProposal` rows.
- **Redacted Bounded Context (`assistant_context.py`):** Context builders include only bounded challenge metadata, file analyzer summaries/badges (no raw bytes, hashes, or host filenames), redacted finding titles, counts of unlocked hints (`is_unlocked=True` only — locked hints are never queried), and a redacted question (`<= 4,096` bytes canonical JSON). Default flags, custom `flag_format_regex`, confirmed encrypted flags (`ReportRedactor`, failing closed on `ReportProtectionError`), sensitive log patterns, and API-key prefixes (`sk-*`, `AIza*`, `gsk_*`, `ghp_*`) are scrubbed before preview or egress.
- **Privacy Gates & SSRF Defense (`assistant_providers_registry.py`, `assistant_provider.py`):** Thin `httpx` + Pydantic v2 adapters only (`litellm` banned). Local (`demo`, `ollama`, `lm_studio`), OpenRouter (`provider.zdr=true`, `data_collection="deny"`), Groq, OpenAI (`store=false`), and Anthropic are available with explicit retention disclosures; `gemini` and `deepseek` are blocked by default unless the admin explicitly acknowledges their retention/training policies. Fixed cloud endpoints cannot be overridden; `ollama`/`lm_studio` are restricted to loopback HTTP; `custom` HTTPS blocks non-canonical IPv4 literals, internal hostnames, private/loopback/link-local/ULA/mapped IPs, and pins DNS at socket connect time (`_PinnedPublicBackend`); `gemini` blocks `/` and `..` in `model_name` and passes keys strictly via `x-goog-api-key`. Upstream outputs are validated strictly, stripped of Markdown external images and HTML tags, scrubbed of flags/secrets, and rendered as escaped React text (`Cache-Control: no-store`, `img-src 'self' data: blob:;`).

---

## 9. Confinement & Read-Only Offline Tooling (`bwrap` + `seccomp-bpf`)

- **Bubblewrap + Seccomp-BPF Confinement (`backend/runner/confinement.py`, `backend/runner/executor.py`):** Confined offline tools (`readelf`, `objdump`, `pdfid`, `sevenz`, `steghide_info`, `upx_info`) execute under `bwrap` with unshared user/net/pid/ipc/uts/cgroup namespaces (`--unshare-all --unshare-user --disable-userns --new-session --die-with-parent --cap-drop ALL`), minimal read-only usrmerge mounts (`/home` omitted), read-only `/work/target_artifact`, bounded 32 MiB `--tmpfs /tmp`, scrubbed environment (`--clearenv`), and classic seccomp-BPF (`x86_64`/`aarch64`) blocking `ptrace`, `unshare`, `setns`, `mount`, `bpf`, `io_uring_setup`, and kernel module/keyring syscalls with `EPERM`.
- **AST Boundary Preserved:** `confinement.py` builds argv/BPF bytes as pure data without importing `subprocess`; `executor.py` remains the sole module allowed to spawn subprocesses.
- **Fail-Closed Enforcement:** `execute_argv()` refuses to run `require_confinement=True` tools if `probe_confinement()` is unavailable (negative results expire after a 5s TTL), `submit_job()` rejects with HTTP `503`, `GET /api/v1/tools` reports `available=False`, and `ChallengeWorkspaceView` disables confined tools when confinement is inactive. Workdir paths and `/work/target_artifact` are scrubbed from all streamed/stored output.

---

## 10. Parameterized Recipes, Importers & Investigation Bundles

- **Bounded Parameterized Recipes (`backend/engines/crypto/encodings.py`):** Preserves the `12`-step chain cap (`_MAX_RECIPE_STEPS`), `65,536`-char per-step output truncation, `262,144`-byte `zlib`/`gzip` decompression limit (`eof` enforced), `256`-byte XOR key cap, and `validate_safe_flag_regex()` ReDoS validation (`<= 128` chars, `<= 64` matches) on `regex_extract`. Saved recipes are owner-scoped in `Setting` (`crypto_recipe:<owner_id>:<recipe_id>`), capped at `100` per non-admin user, redacted on save (`redact_forensics_text`), and strictly isolated (`GET`/`DELETE` enforce owner/admin access).
- **CyberChef & Workbench Recipe Import (`backend/engines/crypto/recipes_io.py`, `backend/app/main.py`):** Zero `eval`, `exec`, or `ast.literal_eval`. `_AssistantBodyLimit` rejects `> 512 KiB` HTTP bodies pre-parse (`413`), `load_json_unique()` rejects duplicate JSON keys, baked CyberChef argument parsing enforces `_MAX_ARG_NESTING_DEPTH = 16` / `_MAX_CALL_ARGS_LEN = 32_768`, and unsupported operations emit explicit warnings instead of failing silently.
- **Investigation Bundle Importer (`backend/app/services/investigation_import.py`, `backend/app/api/v1/kb.py`):** `_AssistantBodyLimit` rejects `> 2 MiB` bodies pre-parse (`413`), `parse_investigation_bundle_json()` rejects duplicate JSON keys, enforces `250` nodes / `500` edges and entity caps (`50` notes, `50` findings, `50` flags, `25` techniques), and rejects cycles/self-loops via iterative 3-color DFS (`422`). Commits acquire write access (`authorize_challenge_write`), enforce non-archived challenge status, redact notes/findings/evidence (`ReportRedactor.redact_structure` + `redact_forensics_text`), and vault deduplicated flags via `VaultCipher` under `Cache-Control: no-store`.
