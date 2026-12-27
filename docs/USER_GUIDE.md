# CTFForge User Guide

CTFForge is a personal, security-hardened CTF intelligence and offline automation workbench built on FastAPI, SQLite WAL, and React 19.

---

New here? Start with the [10-minute walkthrough](WALKTHROUGH.md).

## 1. Starting CTFForge (`./ctfforge`)

Run from the repository root:

```bash
./ctfforge
```

- **Default Passwordless Local Mode (`http://127.0.0.1:8080`):** Opens straight into **Mission Control Overview** without a login screen via a launcher-owned, single-use `0600` local HTML bootstrap capability (`work/local_bootstrap/launch-*.html`) verified only for your single-user loopback workstation (`LOCAL · NO AUTH` and `Local Mode · CSRF Enforced` badges active). Requires loopback IP/Host/Origin, rejects proxy headers (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`), rejects unauthorized loopback API clients lacking the launcher handoff or reconnect capability, and requires a single active admin account.
- **Headless / Deferred Browser Launch (`--no-browser`):** Pass `./ctfforge --no-browser` to start local passwordless mode without invoking `xdg-open` automatically.
- **Click `Reset local session`** (bottom/top bar refresh icon) to disconnect the local session (`Local Session Disconnected` card) or reconnect manually using the single-use in-memory capability (stored only in memory — never in `localStorage`/`sessionStorage`, logs, URLs, or CLI arguments) without login loops.
- **Trust Boundary Note:** Passwordless local handoff defends against remote hosts, DNS rebinding, cross-site/cross-origin browser requests, sibling local-port apps, and other unprivileged OS accounts lacking `0700`/`0600` read access; malicious code running as the **same OS user (`uid`)** or `root` can read `0600` workspace/DB/dotenv files directly and remains out of scope for passwordless local mode (use `--auth` when multi-user or untrusted local code separation is needed).
- **Authenticated Mode (`--auth`):**
  ```bash
  ./ctfforge --auth
  ```
  Revokes prior passwordless local sessions and requires Argon2id username/password authentication.
- **Other Options:**
  - `./ctfforge --port 8081` — Run on a non-reserved port (`1024..65535`; blocks `3000`, `5173`, `8000`, `9001` and leading zeros).
  - `./ctfforge --data-dir /path/to/dir` — Use a separate data/SQLite/blobs directory. Prepare a new one with `make db-init DATA_DIR=/path/to/dir` and `make admin DATA_DIR=/path/to/dir`.
  - `./ctfforge --dev` — Authenticated API (`:8080`) + Vite HMR (`:5174`).
  - `./ctfforge --check` — Read-only readiness check (sandbox, 11 tools, FTS5, permissions). Exit code `0` is ready, `1` means fix something first, `2` means CTFForge starts but its tools are blocked. Add `--json` for the full report.

## Interfaces (`OBSIDIAN`, `PARADOX`, `GHOST PROTOCOL`)

Press **`Alt+Shift+A`** (or click the Appearance button) to open Appearance Studio, or switch directly with:
- **`Alt+Shift+1` — OBSIDIAN** (default): Graphite engineering IDE workspace with collapsible explorer and output dock.
- **`Alt+Shift+2` — PARADOX**: Floating-window desktop environment with taskbar, dock, and virtual desktops.
- **`Alt+Shift+3` — GHOST PROTOCOL**: Structured monospace terminal console with a non-shell command bar and optional CRT scanlines (off by default).

All three interfaces share a single live view host, so switching preserves open tabs, unsaved drafts, and active jobs without reloading.

> **Shortcut:** Press **`Ctrl+K`** (`Cmd+K`) anywhere to open the live **Command Palette** (navigates modules and performs live FTS5 Knowledge Base search). Click the keyboard icon in the header for the full shortcut reference.

---

## 2. Core Operations: Dashboard, Challenges, Jobs & Reports

- **Dashboard (`Mission Control Overview`):** Live counts of active/solved challenges, background jobs, confirmed vs. candidate flags, how many tools are installed and whether the sandbox works, and recent activity.
- **Challenges & Workspace:**
  - Click **Challenges → New Challenge** to configure title, category, difficulty, points, optional custom `flag_format_regex`, tags, description, and inert remote connection notes.
  - **Challenge Files (left pane):** Click **Upload** (streamed up to 50 MB/file, 200 MB/challenge into content-addressed `data/blobs/`). Automatic triage runs immediately. Filter by name/MIME/SHA or uploaded vs. carved child files.
  - **Overview & Flags:** Review encrypted flag candidates (`CTF{***REDACTED***}`), **Reveal** (audit-logged), or **Confirm** to mark the challenge `solved`.
  - **Analysis & Hex Viewer:** Inspect hashes, magic/MIME mismatch, block Shannon entropy, ASCII/UTF-16 strings/IOCs, Pillow/ExifTool/Binwalk metadata, embedded signatures, and raw hex/ASCII pages.
  - **Findings & Notes / Writeup & Report:** Record Markdown notes and structured findings; save versioned writeups and export redacted Markdown reports (**Reports** page exports single or solved bundles; plaintext flags remain withheld unless explicitly opted in).
- **Jobs Page:** Filter global job history, inspect stdout/stderr in the read-only Output Dock, cancel running jobs, or download scrubbed job artifacts.

---

## 3. Allowlisted Offline Tools (`Tools` & Challenge `Jobs & Tools`)

All 11 CLI tools run via `backend/runner/executor.py` (`shell=False`, scrubbed environment, `0400` read-only `./target_artifact`, POSIX `rlimits`, process-group kill timeout, workdir path scrubbing). When host `bwrap+seccomp` is active, all 11 run confined; tools marked **bwrap** fail closed (`503` / disabled UI) if confinement is unavailable:

1. **`file`** — libmagic identification (`brief`, `mime`)
2. **`strings`** — ASCII/UTF-16 strings (`min_len`, `encoding`, `offset_radix`)
3. **`exiftool`** — Allowlist-sanitized metadata (`json_output`, `numeric`)
4. **`binwalk`** — Read-only signature scan (`search_all`, `verbose`; never auto-extracts `-e`)
5. **`tshark`** — Offline PCAP summary/protocol/DNS/HTTP/TLS inspection (`max_packets`)
6. **`readelf`** *(bwrap+seccomp)* — ELF headers, sections, symbols, dynamic, relocs, notes (`wide`)
7. **`objdump`** *(bwrap+seccomp)* — Object/ELF headers, sections, symbols, disassembly (`intel_syntax`)
8. **`pdfid`** *(bwrap+seccomp)* — PDF structural keyword inspection (`all_names`, `extra`)
9. **`sevenz`** *(bwrap+seccomp)* — Strictly list-only `7z l [-slt] -ba` archive inspection
10. **`steghide_info`** *(bwrap+seccomp)* — Read-only `steghide info -p ""` header probe
11. **`upx_info`** *(bwrap+seccomp)* — Packer list (`-l`) or stream integrity verify (`-t`); never unpacks

---

## 4. Clean-Room Labs (`Crypto`, `Forensics & Stego`, `Web`, `Binary`)

- **Crypto Lab:** Bind a challenge + artifact (up to 32 KB) or work standalone across 8 tabs:
  - **AutoSolve & Triage:** Bounded beam search (`<= 8,192` chars) with verified flag matching vs. unverified heuristics.
  - **Encodings & Recipes:** Build parameterized chains up to **12 steps** (Base64/32/58/85/Ascii85/Hex/Binary/Octal/Decimal/URL/HTML, ROT5/13/18/47, Atbash, Caesar, Vigenere, Rail Fence, repeating XOR, Morse, A1Z26, reverse, strip whitespace, ReDoS-safe `regex_extract`, bounded Zlib/Gzip Base64). Save/load/delete owner-scoped recipes, **Export JSON**, or **Import CyberChef URL / JSON / CTFForge Bundle** (`<= 512 KiB`, dry-run preview + warnings for unmapped ops).
  - **Classical & Frequency, XOR Workbench, AES/ChaCha20/DES, RSA Attacks, CBC Padding Oracle Sim, Hash ID & Digests:** Deterministic offline solvers with Save as Finding / Note / Flag Candidate attribution.
- **Forensics & Stego Lab:** Bounded structural triage, redacted hex & strings, signature carving + child artifact promotion, safe single-depth archive extraction (ZIP/TAR/GZIP/BZIP2/XZ/Zstd), PNG repair/bit-planes/LSB/GIF frames, WAV PCM LSB & STFT spectrogram, and pure-Python PCAP stream reassembly.
- **Web Security Lab:** Offline inspection of pasted or uploaded raw HTTP requests/responses, HAR 1.2 archives, JWT headers/claims, and defensive static source patterns (no network requests).
- **Binary Analysis Lab:** Static local ELF/PE header parsing, security mitigation checks (NX, PIE, Canary, RELRO), section tables, and bounded ASCII string summaries.

---

## 5. Structured AI Assistant & Optional Privacy-Aware Providers

- Expand **Optional assistant** inside any non-archived Challenge Workspace (**Overview & Flags**):
  - **Quick Demo:** Offline deterministic triage disclosure (`preview` -> single-use `consent` -> proposal).
  - **Structured Triage:** Single-turn redacted context (`<= 4,096` bytes; locked hints, raw bytes, hashes, host filenames, and flags stripped) -> preview exact SHA-256 digest & egress badge (`LOCAL · ZERO EGRESS` vs. `EXTERNAL EGRESS`) -> explicit confirmation -> human review (**Approve** or **Approve & Save as Finding**).
- **Settings → Optional Privacy-Aware AI Provider Profiles (Admin):** Enable **Ollama** / **LM Studio** (`127.0.0.1` only), **OpenRouter** (Zero Data Retention), **Groq**, **OpenAI** (`store=false`), **Anthropic**, opt-in-gated **Google Gemini** / **DeepSeek**, or custom public DNS-pinned HTTPS endpoints. API keys are MultiFernet-encrypted at rest (`VaultCipher`) and never returned on read APIs.

---

## 6. Knowledge Base, Investigation Graph & Safe Scripts

- **Knowledge Base (`Knowledge Base`):** Full-text SQLite FTS5 search (`challenges`, `writeups`, `findings`, `notes`, `techniques`, `commands`), solve statistics, per-user reusable techniques, and saved typed tool presets (`SavedCommand`).
- **Investigation Graph (`Investigation Graph` tab):** Interactive column-laid-out DAG linking Challenge, Files, Analyses, Jobs, Safe Scripts, Findings, Notes, Masked Flags, Techniques, and Writeup.
  - Use **Node-Kind Filter** chips to focus the graph; click or press `Enter` on any node to highlight its upstream ancestors and downstream descendants.
  - Link/unlink techniques, or click **Import Bundle** (`<= 2 MiB` JSON) to **Validate & Preview** (dry-run) or commit clean-room investigation bundles (rejects JSON duplicate keys and cyclic graphs via DFS; auto-redacts notes/findings/evidence and vaults/deduplicates flags).
- **Safe Scripts (`Safe Scripts` tab):** Save small offline Python triage scripts validated by an AST-walking allowlist (`hashlib`, `base64`, `binascii`, `codecs`, `json`, `re`, `struct`, `zlib`, `math`), require explicit **Approve** binding the exact `code_sha256`, and execute inside confined subprocesses on bounded artifact bytes (`<= 2 MiB`).

---

## 7. Administration, Scopes, Users & Audit Log

- **Offline Authorization Scopes (`Scopes`):** Record admin-managed explicit target notes/confirmation/revocation for offline documentation (`worker-net` live scanning remains disabled).
- **Settings, Users & Audit Log:** Manage non-secret/MultiFernet-encrypted runtime settings (internal `crypto_recipe:*` and `assistant.*` keys are isolated from generic settings APIs), provision/disable users under `--auth`, and review secret-scrubbed audit events.

---

## 8. Known Limitations

1. **Single-Process Local Scope:** Verified runtime is `--workers 1` + SQLite WAL + `InlineJobBackend`. Multi-worker Uvicorn, Docker Compose/PostgreSQL/Redis/`RQJobBackend`/Caddy, and remote deployments are statically prepared but unverified live.
2. **Confinement Prerequisites:** All 11 offline tools require Linux `bwrap` AND `seccomp-BPF` unprivileged user namespaces (`bwrap+seccomp`) for confinement; the 6 confined tools (`readelf`, `objdump`, `pdfid`, `sevenz`, `steghide_info`, `upx_info`) intentionally fail closed (`503` / version unavailable) if either `bwrap` or `seccomp-BPF` is missing or blocked.
3. **Excluded / Deferred Scope:** Live target scanning/exploitation, dynamic Pwn execution, autonomous multi-agent AI loops, MCP servers, primary-origin CyberChef hosting, and Phase 12 remain excluded.
4. **Tool Exit Semantics:** `steghide_info` and `upx_info` return non-zero (`failed` job status) on normal non-stego WAVs or unpacked ELFs by upstream tool convention (`exit=1` / `exit=2`); check Output Dock stderr for details.
5. **Reports and Links:** Exported reports list files and findings separately and do not show which file a finding is linked to. The Investigation Graph shows it.
6. **No Password Reset:** There is no command or page to reset a forgotten password. Keep it in a password manager. If you first start CTFForge in passwordless mode without running `make admin`, the `admin` account it creates has a random password, so `--auth` cannot be used with it.
