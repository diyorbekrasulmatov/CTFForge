"""Host-layout-aware Bubblewrap + classic seccomp-BPF confinement builder.

Note: This module constructs confinement argv lists and raw seccomp-BPF bytecode
strictly as pure data. ``backend/runner/executor.py`` remains the sole module
permitted to spawn subprocesses.
"""

from __future__ import annotations

import os
import platform
import struct
from pathlib import Path

BWRAP_BINARY = "/usr/bin/bwrap"
DEFAULT_TMPFS_SIZE_BYTES = 33_554_432  # 32 MiB

# Linux seccomp / classic BPF constants
_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7

_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_JGE = 0x30
_X32_SYSCALL_BIT = 0x40000000
_BPF_K = 0x00
_BPF_RET = 0x06

_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_ALLOW = 0x7FFF0000
_EPERM = 1

# Syscalls explicitly blocked with EPERM inside confined static tool executions
# (ptrace/process_vm, mount/namespace escapes, kernel modules, bpf/perf, io_uring, keyrings).
_DENIED_SYSCALLS_X86_64: tuple[int, ...] = (
    101,  # ptrace
    310,  # process_vm_readv
    311,  # process_vm_writev
    165,  # mount
    166,  # umount2
    155,  # pivot_root
    161,  # chroot
    272,  # unshare
    308,  # setns
    321,  # bpf
    298,  # perf_event_open
    246,  # kexec_load
    320,  # kexec_file_load
    175,  # init_module
    313,  # finit_module
    176,  # delete_module
    169,  # reboot
    167,  # swapon
    168,  # swapoff
    425,  # io_uring_setup
    323,  # userfaultfd
    250,  # keyctl
    248,  # add_key
    249,  # request_key
)

_DENIED_SYSCALLS_AARCH64: tuple[int, ...] = (
    117,  # ptrace
    270,  # process_vm_readv
    271,  # process_vm_writev
    40,   # mount
    39,   # umount2
    41,   # pivot_root
    51,   # chroot
    97,   # unshare
    268,  # setns
    280,  # bpf
    241,  # perf_event_open
    104,  # kexec_load
    294,  # kexec_file_load
    105,  # init_module
    273,  # finit_module
    106,  # delete_module
    142,  # reboot
    224,  # swapon
    225,  # swapoff
    425,  # io_uring_setup
    282,  # userfaultfd
    219,  # keyctl
    217,  # add_key
    218,  # request_key
)

_READ_ONLY_SYSTEM_PATHS: tuple[str, ...] = (
    "/etc/ld.so.cache",
    "/etc/magic",
    "/etc/magic.mime",
    "/etc/alternatives",
    "/etc/ssl/certs",
)


def _bpf_stmt(code: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, 0, 0, k)


def _bpf_jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k)


def build_seccomp_bpf_bytes(machine: str | None = None) -> bytes | None:
    """Build raw struct sock_filter[] seccomp-BPF program bytes for x86_64 or aarch64."""
    arch = (machine or platform.machine()).strip().lower()
    if arch in ("x86_64", "amd64"):
        audit_arch = _AUDIT_ARCH_X86_64
        denied = _DENIED_SYSCALLS_X86_64
    elif arch in ("aarch64", "arm64"):
        audit_arch = _AUDIT_ARCH_AARCH64
        denied = _DENIED_SYSCALLS_AARCH64
    else:
        return None

    insns: list[bytes] = [
        _bpf_stmt(_BPF_LD | _BPF_W | _BPF_ABS, 4),  # seccomp_data.arch
        _bpf_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, audit_arch, 1, 0),
        _bpf_stmt(_BPF_RET | _BPF_K, _SECCOMP_RET_KILL_PROCESS),
        _bpf_stmt(_BPF_LD | _BPF_W | _BPF_ABS, 0),  # seccomp_data.nr
    ]
    total = len(denied)
    if audit_arch == _AUDIT_ARCH_X86_64:
        # x32 calls share the x86_64 arch value but use different numbers, which
        # would slip past the deny list below. Send them all to EPERM.
        insns.append(_bpf_jump(_BPF_JMP | _BPF_JGE | _BPF_K, _X32_SYSCALL_BIT, total + 1, 0))
    for idx, syscall_nr in enumerate(denied):
        insns.append(_bpf_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, syscall_nr, total - idx, 0))
    insns.append(_bpf_stmt(_BPF_RET | _BPF_K, _SECCOMP_RET_ALLOW))
    insns.append(_bpf_stmt(_BPF_RET | _BPF_K, _SECCOMP_RET_ERRNO | _EPERM))
    return b"".join(insns)


def has_bwrap_binary() -> bool:
    """Return True if /usr/bin/bwrap exists and is executable."""
    p = Path(BWRAP_BINARY)
    return p.is_file() and bool(p.stat().st_mode & 0o111)


def build_bwrap_argv(
    inner_argv: list[str],
    *,
    workdir: Path,
    seccomp_fd: int | None = None,
    read_only_workdir: bool = True,
    tmpfs_size_bytes: int = DEFAULT_TMPFS_SIZE_BYTES,
) -> list[str]:
    """Construct a fail-closed, usrmerge-aware bwrap command line."""
    if not inner_argv:
        raise ValueError("inner_argv cannot be empty")
    safe_tmpfs = max(1_048_576, min(int(tmpfs_size_bytes), 134_217_728))

    argv: list[str] = [
        BWRAP_BINARY,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
    ]

    for name in ("bin", "lib", "lib64", "sbin"):
        host_path = Path("/") / name
        if host_path.is_symlink():
            target = os.readlink(host_path).lstrip("/")
            if target.startswith("usr/"):
                argv.extend(["--symlink", target, f"/{name}"])
            else:
                argv.extend(["--symlink", f"usr/{name}", f"/{name}"])
        elif host_path.is_dir():
            argv.extend(["--ro-bind", f"/{name}", f"/{name}"])

    for sys_path in _READ_ONLY_SYSTEM_PATHS:
        if Path(sys_path).exists():
            argv.extend(["--ro-bind", sys_path, sys_path])

    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            str(safe_tmpfs),
            "--tmpfs",
            "/tmp",
            "--ro-bind" if read_only_workdir else "--bind",
            str(workdir),
            "/work",
            "--chdir",
            "/work",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "LC_ALL",
            "C.UTF-8",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
        ]
    )

    if seccomp_fd is not None:
        argv.extend(["--seccomp", str(seccomp_fd)])

    argv.append("--")
    argv.extend(inner_argv)
    return argv


def build_probe_argv(workdir: Path, *, seccomp_fd: int | None = None) -> list[str]:
    """Return a minimal benign bwrap probe command line."""
    return build_bwrap_argv(
        ["/usr/bin/true"],
        workdir=workdir,
        seccomp_fd=seccomp_fd,
        read_only_workdir=True,
    )
