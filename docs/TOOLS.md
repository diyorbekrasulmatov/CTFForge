# CTFForge Tool Runner & Security Architecture

> **Core Invariant:** `backend/runner/executor.py` is the **only** Python module permitted to import `subprocess` or spawn OS processes. Enforced via AST static analysis in `backend/scripts/lint_and_typecheck.py` and `backend/tests/security/test_phase3_runner_security.py`.

---

## 1. Execution Pipeline

1. **Typed Request Validation (`runner/validators.py`):**
   - Requests pass `tool_id` + structured JSON `params` (never a raw shell command).
   - Every tool parameter model inherits `StrictToolParams` (`extra="forbid"`), rejecting unknown keys, arbitrary flags, or option injection.
2. **Isolated Workdir Staging (`runner/executor.py`):**
   - Each job gets a unique temporary scratch directory under `settings.workdir_dir`.
   - The target content-addressed blob is copied as `./target_artifact` (`0400` read-only) so untrusted upload filenames never reach CLI argv.
3. **Hardened Execution (`runner/executor.py`, `runner/limits.py`):**
   - `shell=False`, scrubbed `env`, `stdin=DEVNULL`, `start_new_session=True`.
   - POSIX `rlimit` bounds (`RLIMIT_CPU=15s`, `RLIMIT_AS=1536MB`, `RLIMIT_FSIZE=32MB`).
   - Note on `RLIMIT_NPROC`: omitted in `dev-local` host execution because Linux enforces `RLIMIT_NPROC` across the entire OS UID; container deployments enforce per-container `pids_limit: 64`.
   - Wall-clock deadline (default `20s`) and cancellation polling kill the entire process group via `os.killpg(pid, signal.SIGKILL)`.
   - Combined stdout+stderr is capped at `262,144` bytes with `is_truncated=True` recorded when exceeded.

---

## 2. Allowlisted Offline Tools (Phase 3)

| Tool ID | Binary Candidates | Worker Profile | Typed Parameters |
|---|---|---|---|
| `file` | `/usr/bin/file`, `/bin/file` | `offline` | `brief: bool`, `mime: bool` |
| `strings` | `/usr/bin/strings` | `offline` | `min_len: int (3..64)`, `encoding: s/S/l/b/L/B`, `offset_radix: none/x/d/o` |
| `exiftool` | `/usr/bin/exiftool` | `offline` | `json_output: bool`, `numeric: bool` |
| `binwalk` | `/usr/bin/binwalk3`, `/usr/bin/binwalk` | `offline` | `search_all: bool`, `verbose: bool` |
| `tshark` | `/usr/bin/tshark` | `offline` | `mode: summary/protocols/conversations/dns/http/tls`, `max_packets: int (1..5000)` |
| `readelf` | `/usr/bin/readelf` | `offline` (`bwrap+seccomp`) | `section: headers/sections/symbols/dynamic/relocs/notes`, `wide: bool` |
| `objdump` | `/usr/bin/objdump` | `offline` (`bwrap+seccomp`) | `mode: headers/sections/symbols/disassemble`, `intel_syntax: bool` |
| `pdfid` | `/usr/bin/pdfid` | `offline` (`bwrap+seccomp`) | `all_names: bool`, `extra: bool` |
| `sevenz` | `/usr/bin/7z` | `offline` (`bwrap+seccomp`) | `technical: bool` (strictly list-only `7z l [-slt] -ba -- ./target_artifact`) |
| `steghide_info` | `/usr/bin/steghide` | `offline` (`bwrap+seccomp`) | _(no flags; strictly `steghide info -p "" ./target_artifact`)_ |
| `upx_info` | `/usr/bin/upx` | `offline` (`bwrap+seccomp`) | `test_integrity: bool` (`-l` list or `-t` integrity verify; never unpacks) |

---

## 3. Fail-Closed Confinement (`runner/confinement.py`, Milestone 2)

- Tools marked `require_confinement=True` (`readelf`, `objdump`, `pdfid`, `sevenz`, `steghide_info`, `upx_info`) execute exclusively inside Bubblewrap (`/usr/bin/bwrap`) with `--unshare-all`, `--unshare-user`, `--disable-userns`, `--new-session`, `--die-with-parent`, `--cap-drop ALL`, usrmerge-aware read-only mounts (`/usr`, `bin/lib/lib64/sbin`, `/etc/alternatives`, `/etc/ld.so.cache`, `/etc/magic`, `/etc/ssl/certs`), bounded 32 MiB `--tmpfs /tmp`, read-only `--ro-bind` `/work` (`target_artifact` `0400`), `--clearenv`, and a classic seccomp-BPF syscall filter (`amd64` / `arm64`) returning `EPERM` on `ptrace`, `process_vm_*`, `mount`, `unshare`, `setns`, `bpf`, `io_uring_setup`, and keyring/module syscalls.
- If `bwrap` or user namespaces are unavailable, `GET /api/v1/tools` reports tools as `sandbox_unavailable` (`confinement_active=False`), `POST /api/v1/challenges/{id}/jobs` fails closed (`503`), `ChallengeWorkspaceView` disables selection/execution, and `runner/executor.py` refuses unconfined launch.
- Negative `probe_confinement()` results expire after a `5s` TTL (`_CONFINEMENT_NEGATIVE_TTL_SECONDS`).

---

## 4. What the Tool Status Means

| Status | What was checked |
|---|---|
| `NOT INSTALLED` | No binary at the expected path |
| `SANDBOX UNAVAILABLE` | The binary exists, but the sandbox test failed, so CTFForge will not start it |
| `CHECK FAILED` | The binary exists and the sandbox works, but the tool's version command failed |
| `READY` | The tool's version command ran under the enforced policy |

`READY` shows that a tool starts. It does not show that a job on your file will succeed. The **Tool Registry** page also shows the last successful job for each tool, which is the evidence of a real run. `steghide_info` and `upx_info` return an error code for ordinary files without hidden or packed data, so they can be `READY` without a successful job.
