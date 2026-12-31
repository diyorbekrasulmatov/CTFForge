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
5. **Browser checks (`make verify-browser`):** see below.

## Browser Checks

The scripts use Selenium with headless Chromium and ChromeDriver. Install the prerequisites once:

```bash
sudo apt install chromium chromium-driver
make browser-deps
```

Then run all three checks:

```bash
make verify-browser
```

| Name | Script | What it covers |
|---|---|---|
| `workflow` | `verify_workflow.py` | Sign in, create a challenge, upload a file, read its analysis, run a tool, confirm a flag, link a finding, check the graph and download the redacted report |
| `smoke` | `verify_browser.py` | Labs, assistant consent, knowledge base, scopes and passwordless mode |
| `interfaces` | `verify_multi_interface.py` | OBSIDIAN, PARADOX and GHOST switching with preserved drafts, at five screen sizes |

- Run one check with, for example, `./scripts/verify_browsers.sh workflow`.
- Each run builds the interface into a temporary folder and uses a new database, new secrets and made-up accounts. It never touches `frontend/dist` or `data/`.
- Screenshots go to a new temporary folder, printed at the end. Choose a folder with `--screenshots DIR`.
- Set `CTFFORGE_CHROME` and `CTFFORGE_CHROMEDRIVER` if they are not in `/usr/bin`. Their major versions must match.
- The `workflow` and `interfaces` checks run a real sandboxed job, so they need a working sandbox. Check it with `./ctfforge --check`.

## Continuous Integration

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`. A push to another branch without a pull request does not start it. The backend, frontend and browser jobs run separately.

### Known warning: Binwalk package

While CI installs Ubuntu's `binwalk` package, the installer prints a warning about that package's own Python code. CTFForge neither contains nor imports this code. It only starts the installed `binwalk` program in the sandbox, and prefers `binwalk3` when that is installed. The warning does not affect any result, and only a newer Ubuntu package can remove it. CI leaves it visible on purpose.

## Dependency Audit Exception

CI runs `pip-audit` with one exception.

| | |
|---|---|
| Advisory | `CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`: Pillow `ImageMath` integer division can crash the process |
| Why it remains | It affects every release up to 13.0.0, the newest on PyPI when last checked on 2026-12-27. No fixed release exists |
| Exposure | The crash needs an `ImageMath` divide or modulo. CTFForge never uses `ImageMath`, and `test_dependency_exceptions.py` fails if that changes |
| Remove it when | A fixed Pillow release is on PyPI. Update `backend/requirements.txt`, then delete the `--ignore-vuln` option and this section |
