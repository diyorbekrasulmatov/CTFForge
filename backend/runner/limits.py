"""Process resource limits for sandboxed tool execution."""

from __future__ import annotations

import resource
from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceLimits:
    cpu_seconds: int = 15
    memory_mb: int = 1536
    fsize_mb: int = 32
    wall_timeout_seconds: int = 20
    max_output_bytes: int = 262_144
    nofile_limit: int = 512


def apply_child_rlimits(limits: ResourceLimits) -> None:
    """Apply POSIX rlimits inside child process preexec_fn."""
    cpu_lim = max(1, limits.cpu_seconds)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        pass

    try:
        _nofile_soft, nofile_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        cap_fd = max(64, limits.nofile_limit)
        target_fd_hard = cap_fd if nofile_hard == resource.RLIM_INFINITY else min(nofile_hard, cap_fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(target_fd_hard, cap_fd), target_fd_hard))
    except (OSError, ValueError):
        pass

    mem_bytes = max(64, limits.memory_mb) * 1024 * 1024
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        target_hard = mem_bytes if hard == resource.RLIM_INFINITY else min(hard, mem_bytes)
        target_soft = min(target_hard, mem_bytes)
        resource.setrlimit(resource.RLIMIT_AS, (target_soft, target_hard))
    except (OSError, ValueError):
        pass

    fsize_bytes = max(1, limits.fsize_mb) * 1024 * 1024
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes))
    except (OSError, ValueError):
        pass
