# CTFForge

[![CI](https://github.com/diyorbekrasulmatov/CTFForge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/diyorbekrasulmatov/CTFForge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/diyorbekrasulmatov/CTFForge)](https://github.com/diyorbekrasulmatov/CTFForge/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**A local-first cybersecurity investigation workspace for CTF challenges, digital forensics, sandboxed offline analysis, evidence management, and automated reporting.**

CTFForge brings an entire security investigation into one organized desktop web application running privately on your own Linux machine. Instead of juggling raw files in download folders, disconnected terminal commands, scattered notes, and messy spreadsheets, analysts can upload a file once, examine it with 11 sandboxed command-line tools and built-in offline labs, map out their findings, and export a clean report with flags hidden by default.

![CTFForge OBSIDIAN workspace overview](docs/screenshots/obsidian-dashboard.png)

> **Scope and Maturity:** CTFForge is an early open-source release designed and verified for **single-user, single-process local use** on Linux (`--workers 1`, SQLite WAL, `InlineJobBackend`). Docker Compose, PostgreSQL, Redis/RQ workers, Caddy TLS, and multi-worker deployments are included as static scaffolds and have not been live-verified. Live network scanning and target exploitation are disabled.

---

## Why This Project Exists

During Capture The Flag (CTF) competitions and digital forensics practice, investigation work typically fragments across download folders, terminal scrollback, ad-hoc scripts, notes apps, and browser tabs. That fragmentation creates real operational and security risks:

- **Unsafe file handling:** Running untrusted challenge files directly through CLI parsers (`exiftool`, `binwalk`, `readelf`, `objdump`, etc.) exposes the host machine to parser vulnerabilities.
- **Accidental secret leakage:** Plaintext flags and tokens easily slip into terminal logs, screenshots, or published Markdown writeups.
- **Lost provenance:** It becomes hard to track which extracted artifact, tool output, or note led to a conclusion.

CTFForge solves these problems in a single offline-first workspace with explicit safety boundaries:
- Uploads are stored outside web roots using SHA-256 content-addressed paths.
- External CLI tools run strictly through an allowlisted, typed runner under Linux `bubblewrap` and `seccomp-BPF` (no web shell or free-form arguments).
- Flags are encrypted at rest with `MultiFernet`, masked in list views, and redacted from logs and Markdown exports by default.

---

## Engineering Skills Demonstrated

- **Security Engineering & Threat Modeling:** Argon2id authentication, SHA-256-hashed session tokens, session-bound HMAC-SHA256 CSRF protection, strict `Origin`/`Referer` enforcement, login rate limiting, SSRF protections with DNS pinning for optional AI endpoints, and fail-closed production guards.
- **OS-Level Sandboxing & Process Isolation:** Single subprocess boundary (`backend/runner/executor.py`) enforced by AST checks, typed Pydantic allowlists (`extra="forbid"`), `bubblewrap` filesystem/namespace isolation, classic `seccomp-BPF` syscall filtering (including x32 ABI blocking on `x86_64`), resource limits, and timeouts.
- **Full-Stack Web Architecture:** FastAPI REST API + SSE live streaming backend, SQLAlchemy 2.x with Alembic migrations, SQLite (WAL + FTS5 full-text search), and a strict TypeScript React 19 + Vite 8 + Tailwind CSS 4 frontend featuring three live-switchable workspaces.
- **Applied Cryptography & Data Handling:** `MultiFernet` encryption at rest for flags and secrets, deterministic file triage (hashing, magic-type mismatch, Shannon entropy, IOC extraction), safe archive inspection, and automated redaction pipelines.
- **Testing & CI/CD Discipline:** Static AST security checks, backend pytest unit/integration/security suites, zero-dependency frontend unit test runner, Selenium browser checks including one upload-to-report workflow, and GitHub Actions CI with `pip-audit` and `npm audit`.

---

## Main Features

- **Challenge Management:** Create, filter, tag, hint, and archive challenges (`archived` challenges reject mutating actions with HTTP `409`). Tracks chronological timeline events and UUIDv4 primary keys.
- **Automated File Triage:** Streaming uploads (`50 MB/file`, `200 MB/challenge`) trigger deterministic analysis covering MD5/SHA1/SHA256 hashes, magic-type vs. extension mismatch, Shannon block entropy, ASCII/UTF-16LE strings and IOCs, Pillow/ExifTool/Binwalk metadata, trailing EOF bytes, and non-extracting ZIP/TAR safety inspection.
- **Sandboxed Offline Tool Runner (11 Tools):** `file`, `strings`, `exiftool`, `binwalk`, `tshark`, `readelf`, `objdump`, `pdfid`, `sevenz` (list-only), `steghide_info` (read-only), and `upx_info` (`-l`/`-t` only), streaming output over SSE to a read-only Output Dock.
- **Offline Analysis Labs:**
  - **Crypto Lab:** Multi-step encoding recipes (up to 12 steps), CyberChef URL/JSON and compatible bundle import, bounded BFS autosolve, classical ciphers, XOR workbench, symmetric helpers, local CBC padding oracle simulator, RSA toolkit, and hash/JWT inspection.
  - **Forensics & Steganography Lab:** Signature carving with child-artifact promotion, bounded single-depth archive extraction (`zip`, `tar`, `gzip`, `bzip2`, `xz`, `zstd`), PNG/GIF inspection and repair, WAV LSB/STFT spectrogram, and offline PCAP inspection.
  - **Web Security Lab:** Browser-local inspection of raw HTTP, HAR 1.2, JWTs, and source snippets with zero backend requests until a structured finding is explicitly saved.
  - **Binary Analysis Lab:** Static ELF/PE header parsing, mitigation indicators (NX, PIE, Canary, RELRO), section tables, and string counts. Input binaries are never executed.
- **Investigation Graph, Knowledge Base & Safe Scripts:** SQLite FTS5 search (`Ctrl+K` Command Palette), interactive DAG linking challenges, files, analyses, jobs, findings, notes, masked flags, techniques, and writeups, cycle-checked JSON bundle import, and AST-allowlisted, hash-bound offline Python triage scripts.
- **Findings, Notes & Redacted Reports:** Structured findings, pinnable notes, versioned writeups, and Markdown report exports that omit plaintext flags unless explicitly opted in for a single download.
- **Optional Consent-Gated AI Triage:** Disabled by default. Requires a single-use, SHA-256 payload-digest-bound consent token before sending a redacted, bounded (`<= 4,096` byte) context to a configured provider. Custom HTTPS providers block private/metadata IPs and pin DNS at connect time.
- **Three Selectable Interfaces:** Switch live between **OBSIDIAN** (default IDE workspace), **PARADOX** (floating-window desktop environment), and **GHOST PROTOCOL** (structured monospace console) via `Alt+Shift+1..3` or Appearance Studio (`Alt+Shift+A`) without losing open drafts or running jobs.

---

## Screenshots

Taken with v0.2.0, using made-up challenges and a synthetic image file. The **OBSIDIAN** dashboard is shown at the top of this page.

### OBSIDIAN (Default Engineering Workspace)

**Automatic file analysis:** hashes, entropy, trailing data and a vaulted flag candidate.

![OBSIDIAN analysis tab listing notable properties of an uploaded PNG file](docs/screenshots/obsidian-workspace.png)

**Investigation Graph:** selecting a finding highlights the file and the tool run behind it.

![OBSIDIAN investigation graph with the path from a file through a strings job to a finding highlighted](docs/screenshots/obsidian-graph.png)

**Tool Registry:** the state, version and last successful job of each sandboxed tool.

![OBSIDIAN tool registry showing four tools in the READY state](docs/screenshots/obsidian-tools.png)

### PARADOX (Floating-Window Desktop Environment)

![PARADOX dashboard overview](docs/screenshots/paradox-dashboard.png)

![PARADOX challenge workspace with file details and the process monitor](docs/screenshots/paradox-workspace.png)

### GHOST PROTOCOL (Structured Monospace Console)

![GHOST PROTOCOL dashboard overview](docs/screenshots/ghost-dashboard.png)

![GHOST PROTOCOL challenge workspace with four completed tool jobs](docs/screenshots/ghost-workspace.png)

---

## Architecture

```mermaid
flowchart TB
    UI["Browser SPA (React 19 + TypeScript)\nOBSIDIAN | PARADOX | GHOST PROTOCOL"]
    API["FastAPI Server (127.0.0.1:8080, --workers 1)\nSecurity Headers, Origin/CSRF, Auth, Body Limits"]
    DB["SQLite (WAL + FTS5)\n28 tables, Alembic 0001-0009"]
    BLOBS["Content-Addressed Storage\ndata/blobs/<2hex>/<sha256> (0700)"]
    ENG["Pure Python Engines\nFile Analyzer | Crypto | Forensics | Flags | Safe AST"]
    RUN["runner/executor.py (Sole subprocess Boundary)\nbubblewrap + seccomp-BPF (11 allowlisted tools)"]

    UI -->|"HTTP JSON + HttpOnly Cookie + X-CSRF-Token / SSE"| API
    API --> DB
    API --> BLOBS
    API --> ENG
    API -->|"read-only target_artifact (0400)"| RUN
```

---

## Technology Stack

- **Backend:** Python 3.12+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.x, Alembic, `argon2-cffi`, `cryptography` (`MultiFernet`), `httpx`, `python-multipart`, `python-magic`, Pillow, `pycryptodome`, `numpy`, `scipy`, `zstandard`.
- **Frontend:** React 19, TypeScript (strict), Vite 8, Tailwind CSS 4, `framer-motion`, `lucide-react`.
- **Database:** SQLite 3.46+ with WAL and FTS5 (portable schema definitions compatible with PostgreSQL migrations).
- **Sandboxing:** Linux `bubblewrap` (`bwrap`) + classic `seccomp-BPF` (blocking dangerous syscalls and x32 ABI calls on `x86_64`).
- **CI:** GitHub Actions (backend AST security check, pytest, `pip-audit`, frontend typecheck, unit tests, Vite build, `npm audit`, browser checks).

---

## System Requirements

- **OS:** Linux (`x86_64` or `arm64`) with `bubblewrap` and unprivileged user namespaces enabled for confined tools.
- **Runtimes:** Python 3.12+, Node.js 22.12+ and npm.
- **SQLite:** 3.46+ with FTS5 support.
- **Optional CLI tools (Debian/Ubuntu package names):**
  - `bubblewrap`, `libmagic1`, `file`, `binutils` (`strings`, `readelf`, `objdump`), `libimage-exiftool-perl` (`exiftool`), `binwalk`, `tshark`, `p7zip-full` (`7z`), `steghide`, `upx-ucl`, `pdfid`.

---

## Installation

```bash
git clone https://github.com/diyorbekrasulmatov/CTFForge.git ctfforge
cd ctfforge
make setup   # checks prerequisites, creates backend/.venv, installs Python & npm deps, generates .env (0600), creates the DB
make admin   # creates the local administrator account "admin" and asks for a password (8+ characters)
```

Then check your computer. This changes nothing:

```bash
./ctfforge --check
```

It shows whether the sandbox works and which of the 11 tools can start, and ends with a plain result. Missing tools are optional: each one only disables itself. If the sandbox is unavailable, CTFForge still starts but blocks every tool. See [Sandbox unavailable](docs/ENVIRONMENT.md#sandbox-unavailable).

---

## Quick Start

Start in authenticated mode (recommended):

```bash
./ctfforge --auth
```

Open `http://127.0.0.1:8080` and sign in as `admin` with the password you chose in `make admin`. The first start builds the interface, which takes a few seconds. Press `Ctrl+C` to stop.

New to CTFs? Follow the [10-minute walkthrough](docs/WALKTHROUGH.md) with a made-up file.

Common launcher flags:
- `./ctfforge` — Starts in loopback-only passwordless local mode using a single-use `0600` browser handoff file (trusted single-user OS-account boundary only; pass `--no-browser` to skip auto-opening).
- `./ctfforge --auth` — Requires Argon2id username/password login and revokes prior passwordless local sessions.
- `./ctfforge --dev` — Runs authenticated FastAPI (`:8080`) alongside Vite HMR (`:5174`).
- `./ctfforge --port 8081` — Uses a custom loopback port (`1024..65535`; reserved ports `3000`, `5173`, `8000`, `9001` are blocked).
- `./ctfforge --data-dir /path/to/dir` — Stores SQLite DB and blobs in an alternate directory. Prepare it first with `make db-init DATA_DIR=/path/to/dir` and `make admin DATA_DIR=/path/to/dir`.

Upgrading from v0.1.0? See [the upgrade steps](docs/BACKUP_RESTORE.md#6-upgrading-from-v010-to-v020).

### Typical Workflow
1. Create a challenge under **Challenges** and optionally configure a custom flag regex.
2. Upload a benign challenge file to trigger automatic triage (hashes, magic, entropy, strings, metadata, archive checks).
3. Run allowlisted tools from **Jobs & Tools** and inspect output in the read-only Output Dock.
4. Analyze further in **Crypto**, **Forensics & Stego**, **Web**, or **Binary** labs.
5. Save findings, notes, and masked flag candidates; inspect relationships in **Investigation Graph**.
6. Export a Markdown report from **Reports** (flags remain redacted unless explicitly opted in).

---

## Security Model

- **Authentication & Sessions:** Argon2id password hashing (with dummy verification for unknown usernames), 256-bit random session tokens stored strictly as SHA-256 hashes, `HttpOnly` + `SameSite=Strict` cookies (`Secure` in `prod`), and per-IP/username login rate limiting.
- **CSRF Protection:** Session-bound HMAC-SHA256 `X-CSRF-Token` verified on all state-changing routes alongside `Origin`/`Referer` enforcement.
- **Sole Subprocess Boundary:** `backend/runner/executor.py` is the only Python module allowed to import `subprocess`, enforced by AST checks in CI and pytest. All tools use `shell=False`, typed Pydantic schemas (`extra="forbid"`), read-only `./target_artifact` (`0400`), rlimits, wall-clock timeouts, process-group `SIGKILL`, and output byte caps.
- **Fail-Closed Sandboxing:** `CTFFORGE_ALLOW_HOST_EXECUTION` defaults to `false`. Tools run under `bwrap` + `seccomp-BPF` (including x32 ABI blocking on `x86_64`) and refuse to execute when confinement is unavailable.
- **Encryption & Redaction:** Flags, secret settings, offline review scope targets, and AI provider keys are encrypted with `MultiFernet`. Logs, audit records, tool outputs, and default Markdown exports scrub secrets and flags, withholding incomplete trailing lines on truncation or timeout.
- **Production Guard:** `CTFFORGE_RUN_MODE=prod` refuses to start with placeholder secrets, `DEBUG=true`, `ALLOW_HOST_EXECUTION=true`, `AUTH_ENABLED=false`, `COOKIE_SECURE=false`, or SQLite.

For the full threat model and vulnerability reporting instructions, see [docs/SECURITY.md](docs/SECURITY.md) and [SECURITY.md](SECURITY.md).

---

## Known Limitations

- **Single-process runtime only:** Only single-worker FastAPI (`--workers 1`) with SQLite WAL and `InlineJobBackend` is verified. Custom flag regex synchronization and the live SSE `JobEventBus` are process-local.
- **Unverified deployment scaffolds:** Docker Compose (`compose.yaml`, `compose.prod.yaml`), PostgreSQL, Redis/RQ workers, and Caddy TLS configurations are statically prepared and not live-tested.
- **In-process file parsing:** Automated triage and the Python lab engines (including Pillow image parsing) run inside the API process, not in the `bwrap` sandbox. A crafted file that triggers a bug in one of those libraries would affect CTFForge itself. Use a disposable virtual machine for files you believe are hostile. Details are in [docs/SECURITY.md](docs/SECURITY.md#21-in-process-python-parsing).
- **Container sandbox restrictions:** Default Docker seccomp/AppArmor profiles commonly block unprivileged user namespaces required by `bubblewrap`, which causes confined tools to report as unavailable inside containers.
- **Local passwordless trust boundary:** Running `./ctfforge` without `--auth` protects against remote hosts, DNS rebinding, cross-origin browsers, proxy-header spoofing, and other OS users, but any process running as the same OS user can read `.env` and `data/ctfforge.db` directly.
- **Plaintext writeup storage:** Saved writeup narrative fields are stored unredacted in the database for editing (owner/admin-only, `Cache-Control: no-store`). Keep confirmed secrets in the encrypted Flags vault; exports redact by default.
- **No live network tooling:** Scope records document offline review authorization only; active network scanning/exploitation remains disabled.
- **Tool exit conventions:** `steghide_info` and `upx_info` return non-zero exit codes on normal non-stego files or unpacked binaries; inspect stderr in the Output Dock.

---

## Testing

```bash
make lint     # Python AST security check + TypeScript typecheck
make test     # Backend pytest suite + frontend unit tests (37 suites)
make build    # TypeScript check + Vite production bundle
make verify-browser   # optional: browser checks, needs Chromium and `make browser-deps`
```

GitHub Actions (`.github/workflows/ci.yml`) runs the backend suite, AST security check, frontend typecheck, unit tests, production build, browser checks, `pip-audit` and `npm audit` on every pull request and on pushes to `main`. `pip-audit` has one documented exception: `CVE-2026-137940` in Pillow's `ImageMath`, which CTFForge never uses and for which no fixed release exists yet. See [docs/TESTING.md](docs/TESTING.md#dependency-audit-exception) for the evidence and removal condition.

---

## Documentation

- [Changelog](CHANGELOG.md)
- [10-Minute Walkthrough](docs/WALKTHROUGH.md)
- [User Guide](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE.md)
- [REST API Reference](docs/API.md)
- [Security & Threat Model](docs/SECURITY.md)
- [Tool Runner Guarantees](docs/TOOLS.md)
- [Supported Environment & Requirements](docs/ENVIRONMENT.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Testing Guide](docs/TESTING.md)
- [Backup & Restore Runbook](docs/BACKUP_RESTORE.md)
- [Deployment Guide](docs/DEPLOYMENT.md)

---

## Development & Attribution

CTFForge was designed, directed, security-reviewed, and verified as a personal cybersecurity engineering project, built with AI-assisted development tooling for scaffolding, iterative implementation, documentation, and test generation. All architectural decisions, threat-model constraints, security boundaries, and release checks were reviewed before publication.

Most of the v0.2.0 code, tests and documentation were written by an AI coding agent working from the author's release brief.

---

## Contributing

Contributions and security reviews are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. To report a security issue privately, follow [SECURITY.md](SECURITY.md).

## Responsible Use

Use CTFForge strictly on CTF challenges, synthetic fixtures, and files you are authorized to analyze.

## License

Released under the [MIT License](LICENSE).
