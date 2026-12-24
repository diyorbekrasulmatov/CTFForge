# CTFForge Testing & Verification Guide

## Running the Automated Suite

Use disposable database and blob fixtures.

```bash
make test
```
Or directly:
```bash
PYTHONPATH=backend backend/.venv/bin/python -m pytest -v backend/tests
```

## Static Checks & Frontend Typecheck/Build

```bash
make lint
make build
```

## Test Categories

1. **Unit Tests (`backend/tests/unit/`):**
   - `test_phase1_foundation.py`: Argon2id hashing, MultiFernet encryption & key rotation, flag masking, production fail-closed startup guards, log secret scrubbing.
   - `test_phase4_analyzer_engine.py`: Shannon entropy, extension/magic mismatch, ASCII/UTF-16LE strings + IOCs, trailing EOF bytes, deterministic category suggestions.
2. **Integration Tests (`backend/tests/integration/`):**
   - `test_phase1_auth_api.py`: health, login/me/logout, admin vs. member RBAC, secret settings encryption & read omission.
   - `test_phase2_challenges.py`: challenge CRUD, tags, hints, file uploads, hex slice, encrypted flag masking & audited reveal, timeline, archive.
   - `test_phase3_jobs_tools.py`: allowlisted tool availability and real execution (`file`, `strings`, `exiftool`, `binwalk`), SSE stream, rerun, cancel.
   - `test_phase4_analysis_api.py`: automatic upload analysis and encrypted candidate flag registration.
   - `test_phase5_mvp_workflow.py`: full end-to-end MVP vertical slice from challenge creation to Markdown writeup export.
3. **Security Tests (`backend/tests/security/`):**
   - `test_phase1_security.py`: unauthenticated rejection, CSRF token enforcement, Origin validation, login rate limiting.
   - `test_phase2_uploads_security.py`: filename path traversal & null-byte sanitization, symlink rejection in blob storage, MIME spoofing, per-file & per-challenge 413 quotas.
   - `test_phase3_runner_security.py`: AST check verifying `runner/executor.py` is the sole `subprocess` caller, disallowed tool/option injection rejection, timeout/cancel process-group kill, output cap truncation.
   - `test_phase4_archive_safety.py`: non-extracting ZIP/TAR detection of zip-slip traversal, symlinks, nested archives, and zip-bomb compression ratios.
   - `test_sandbox_policy.py`: fail-closed execution when confinement is unavailable and x32 ABI seccomp-BPF rejection.
4. **Frontend Unit Tests (`frontend/run-tests.mjs`):**
   - `npm --prefix frontend test` compiles and runs all `frontend/src/**/*.test.ts` suites in isolation via TypeScript + Node.js.
5. **Optional Browser E2E (`scripts/verify_browser.py`, `scripts/verify_multi_interface.py`):**
   - Requires local Chromium + Playwright Python package. Run against an isolated `frontend/dist` build and temporary data directory.
