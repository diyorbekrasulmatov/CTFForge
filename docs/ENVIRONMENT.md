# CTFForge Supported Environment & Tool Requirements

CTFForge is designed and verified as a single-user, single-process local workbench on Linux.

## Core Runtimes

| Component | Minimum | Verified Reference |
|---|---|---|
| OS | Linux (with `bubblewrap` + unprivileged user namespaces for sandboxed tools) | Debian/Kali Linux `x86_64` |
| Python | 3.12+ | `3.14.6` (CI tests `3.13`) |
| Node.js / npm | Node.js 22.12+ | `24.18.0` / `11.16.0` (CI tests `22`) |
| SQLite | 3.46+ with FTS5 | `3.46.1` |

## Optional Container & Production Services (Unverified Live)

The repository includes static Dockerfiles and Compose manifests targeting `linux/amd64` and `linux/arm64`:
- PostgreSQL 16 (`compose.yaml`)
- Redis 7 (`compose.yaml`, experimental `rq-experimental` profile)
- Caddy 2 (`compose.prod.yaml`, internal TLS on `127.0.0.1:8443`)

These container configurations have been validated statically but have not been live-tested as a full stack.

## External CLI Tools

All external tools are invoked exclusively via `backend/runner/executor.py` with `shell=False`, typed allowlists, resource limits, and `bwrap` + `seccomp-BPF` confinement:

| Tool ID | Package (Debian/Ubuntu) | Notes |
|---|---|---|
| `file` | `file` (`libmagic1`) | File type identification |
| `strings` | `binutils` | Printable ASCII/UTF-16 strings |
| `exiftool` | `libimage-exiftool-perl` | Allowlist-sanitized metadata |
| `binwalk` | `binwalk` | Read-only signature scan (never extracts) |
| `tshark` | `tshark` | Offline PCAP inspection |
| `readelf` | `binutils` | ELF metadata (confined) |
| `objdump` | `binutils` | Object/ELF disassembly (confined) |
| `pdfid` | `pdfid` *(distro-dependent)* | PDF keyword inspection (confined) |
| `sevenz` | `p7zip-full` | List-only archive inspection (confined) |
| `steghide_info` | `steghide` | Read-only header probe (confined) |
| `upx_info` | `upx-ucl` | Packer list/integrity check (confined) |

Run `./ctfforge --check` to see which tools work on your computer. A missing tool only disables that tool.

## Sandbox unavailable

If `./ctfforge --check` ends with "no analysis tool will run", CTFForge still starts, but every external tool stays blocked. This is deliberate: tools never fall back to running without the sandbox.

1. Install Bubblewrap: `sudo apt install bubblewrap`.
2. If it is installed, your system probably blocks unprivileged user namespaces. Test it with `bwrap --ro-bind / / --unshare-user true`. No output means it works.
3. Ubuntu 23.10 and newer restrict these namespaces with AppArmor, and containers often block them. Changing that is a system-wide security setting, so read your distribution's documentation before you decide. A virtual machine where the feature is enabled is a safe alternative.

## Default Port Allocation

| Service | Default Address | Notes |
|---|---|---|
| Backend API & built SPA | `127.0.0.1:8080` | Loopback only |
| Vite HMR dev server (`--dev`) | `127.0.0.1:5174` | Loopback only |
| Caddy TLS (`compose.prod.yaml`) | `127.0.0.1:8443` | Loopback only |

The launcher (`./ctfforge`) blocks reserved ports `3000`, `5173`, `8000`, and `9001` to avoid colliding with common local services.
