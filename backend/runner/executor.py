"""Sandboxed subprocess executor — THE ONLY module permitted to spawn subprocesses."""

from __future__ import annotations

import codecs
from contextlib import nullcontext
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from engines.scripts.validator import (
    MAX_SCRIPT_INPUT_BYTES,
    ScriptPolicyError,
    compute_code_sha256,
    validate_safe_python_script,
)
from runner.confinement import (
    build_bwrap_argv,
    build_probe_argv,
    build_seccomp_bpf_bytes,
    has_bwrap_binary,
)
from runner.limits import ResourceLimits, apply_child_rlimits
from runner.registry.tools import ToolSpec
from runner.validators import get_offline_tool, validate_and_build_command

_SAFE_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LC_ALL": "C.UTF-8",
    "LANG": "C.UTF-8",
}

TRUNCATED_LINE_NOTICE = "[output truncated at byte limit; incomplete trailing line withheld]\n"
INCOMPLETE_TERMINATION_NOTICE = "[process terminated before EOF; incomplete trailing line withheld]\n"
_JOB_WORKDIR_SEGMENT_RE = re.compile(r"(?:[\\/]+)?job_[0-9a-f]{32}")
_SANDBOX_WORK_ARTIFACT_RE = re.compile(r"(?<![A-Za-z0-9_])/work/target_artifact\b")
WORKDIR_PLACEHOLDER = "[WORKDIR]"

_CONFINEMENT_LOCK = threading.Lock()
_CONFINEMENT_CACHE: dict[str, object] | None = None
_CONFINEMENT_CACHE_AT: float = 0.0
_CONFINEMENT_NEGATIVE_TTL_SECONDS = 5.0

ToolState = Literal["ready", "sandbox_unavailable", "probe_failed", "not_installed"]


def clear_confinement_cache() -> None:
    """Clear the cached confinement probe result (for tests)."""
    global _CONFINEMENT_CACHE, _CONFINEMENT_CACHE_AT
    with _CONFINEMENT_LOCK:
        _CONFINEMENT_CACHE = None
        _CONFINEMENT_CACHE_AT = 0.0


def is_full_confinement_available(probe: dict[str, object]) -> bool:
    """Return True only when both Bubblewrap AND seccomp-BPF enforcement are active."""
    return (
        bool(probe.get("available"))
        and bool(probe.get("bwrap", probe.get("available")))
        and bool(probe.get("seccomp"))
        and probe.get("engine") == "bwrap+seccomp"
    )


def probe_confinement(
    workdir_base: Path | None = None,
    *,
    force_refresh: bool = False,
) -> dict[str, object]:
    """Probe whether verified bwrap + seccomp-BPF confinement works in the current runtime."""
    global _CONFINEMENT_CACHE, _CONFINEMENT_CACHE_AT
    with _CONFINEMENT_LOCK:
        if _CONFINEMENT_CACHE is not None and not force_refresh:
            cached_full = is_full_confinement_available(_CONFINEMENT_CACHE)
            if cached_full or (time.monotonic() - _CONFINEMENT_CACHE_AT) < _CONFINEMENT_NEGATIVE_TTL_SECONDS:
                return dict(_CONFINEMENT_CACHE)

        if not has_bwrap_binary():
            result: dict[str, object] = {
                "available": False,
                "bwrap": False,
                "seccomp": False,
                "engine": "none",
                "reason": "bwrap binary not found",
            }
            _CONFINEMENT_CACHE = dict(result)
            _CONFINEMENT_CACHE_AT = time.monotonic()
            return result

        bpf_bytes = build_seccomp_bpf_bytes()
        if not bpf_bytes:
            result = {
                "available": False,
                "bwrap": True,
                "seccomp": False,
                "engine": "bwrap",
                "reason": "seccomp-BPF filter unavailable for host architecture",
            }
            _CONFINEMENT_CACHE = dict(result)
            _CONFINEMENT_CACHE_AT = time.monotonic()
            return result

        parent_dir: Path | None = None
        if workdir_base is not None:
            _ensure_private_dir(workdir_base, exist_ok=True)
            parent_dir = workdir_base

        with tempfile.TemporaryDirectory(prefix="ctfforge-bwrap-probe-", dir=parent_dir) as tmp_dir:
            seccomp_file = None
            try:
                seccomp_file = tempfile.TemporaryFile()
                seccomp_file.write(bpf_bytes)
                seccomp_file.flush()
                seccomp_file.seek(0)
                seccomp_fd = seccomp_file.fileno()
                os.set_inheritable(seccomp_fd, True)
                probe_argv = build_probe_argv(Path(tmp_dir), seccomp_fd=seccomp_fd)
                proc = subprocess.run(
                    probe_argv,
                    shell=False,
                    cwd=tmp_dir,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=3,
                    pass_fds=(seccomp_fd,),
                )
                if proc.returncode == 0:
                    result = {
                        "available": True,
                        "bwrap": True,
                        "seccomp": True,
                        "engine": "bwrap+seccomp",
                        "reason": None,
                    }
                else:
                    result = {
                        "available": False,
                        "bwrap": True,
                        "seccomp": False,
                        "engine": "none",
                        "reason": "bwrap+seccomp probe failed",
                    }
            except (OSError, subprocess.SubprocessError):
                result = {
                    "available": False,
                    "bwrap": True,
                    "seccomp": False,
                    "engine": "none",
                    "reason": "bwrap+seccomp probe failed",
                }
            finally:
                if seccomp_file is not None:
                    seccomp_file.close()

        _CONFINEMENT_CACHE = dict(result)
        _CONFINEMENT_CACHE_AT = time.monotonic()
        return dict(result)


def _build_trusted_path_variants(paths: tuple[Path | None, ...]) -> tuple[str, ...]:
    variants: set[str] = set()
    for p in paths:
        if p is None:
            continue
        candidates = [str(p)]
        try:
            candidates.append(str(p.resolve()))
        except OSError:
            pass
        for raw in candidates:
            trimmed = raw.rstrip("/\\")
            if not trimmed or trimmed in ("/", "\\", "."):
                continue
            variants.add(trimmed)
            if "/" in trimmed:
                variants.add(trimmed.replace("/", "\\/"))
            if "\\" in trimmed:
                variants.add(trimmed.replace("\\", "\\\\"))
    return tuple(sorted(variants, key=len, reverse=True))


def sanitize_job_workdir_paths(
    text: str,
    *,
    job_dir: Path | None = None,
    workdir_base: Path | None = None,
    storage_dir: Path | None = None,
) -> str:
    """Replace trusted host job-workdir and storage path prefixes with [WORKDIR]."""
    if not text:
        return text
    cleaned = text
    for variant in _build_trusted_path_variants((job_dir, workdir_base, storage_dir)):
        if variant in cleaned:
            cleaned = cleaned.replace(variant, WORKDIR_PLACEHOLDER)
    if "job_" in cleaned:
        cleaned = _JOB_WORKDIR_SEGMENT_RE.sub(
            lambda m: "" if WORKDIR_PLACEHOLDER in cleaned[: m.start()][-len(WORKDIR_PLACEHOLDER) :] else WORKDIR_PLACEHOLDER,
            cleaned,
        )
    if "/work/target_artifact" in cleaned:
        cleaned = _SANDBOX_WORK_ARTIFACT_RE.sub(f"{WORKDIR_PLACEHOLDER}/target_artifact", cleaned)
    # Collapse duplicate adjacent placeholders (e.g. [WORKDIR]/[WORKDIR]/target_artifact -> [WORKDIR]/target_artifact)
    while f"{WORKDIR_PLACEHOLDER}/{WORKDIR_PLACEHOLDER}" in cleaned:
        cleaned = cleaned.replace(f"{WORKDIR_PLACEHOLDER}/{WORKDIR_PLACEHOLDER}", WORKDIR_PLACEHOLDER)
    while f"{WORKDIR_PLACEHOLDER}{WORKDIR_PLACEHOLDER}" in cleaned:
        cleaned = cleaned.replace(f"{WORKDIR_PLACEHOLDER}{WORKDIR_PLACEHOLDER}", WORKDIR_PLACEHOLDER)
    return cleaned


def _ensure_private_dir(path: Path, *, exist_ok: bool) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=exist_ok)
    try:
        if path.stat().st_uid == os.getuid():
            os.chmod(path, 0o700)
    except OSError:
        pass


@dataclass(frozen=True)
class ExecutionResult:
    status: str  # succeeded | failed | timed_out | cancelled
    exit_code: int | None
    stdout: str
    stderr: str
    is_truncated: bool
    error_message: str | None = None
    equivalent_cli: str = ""
    normalized_params: dict[str, Any] | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    terminated_by_signal: bool = False
    drain_error: bool = False


def _finalize_stream_bytes(
    buf: bytearray,
    *,
    was_truncated: bool,
    max_bytes: int,
    notice: str = TRUNCATED_LINE_NOTICE,
) -> str:
    """Decode stream bytes cleanly, dropping any incomplete trailing line on truncation/termination."""
    if not buf:
        return ""
    if not was_truncated:
        return bytes(buf).decode("utf-8", errors="replace")

    last_nl = buf.rfind(b"\n")
    if last_nl == len(buf) - 1:
        # Output ended cleanly right after a newline; nothing partial exists.
        return bytes(buf).decode("utf-8", errors="replace")

    notice_bytes = notice.encode("utf-8")
    if last_nl == -1:
        return notice if len(notice_bytes) <= max_bytes else ""

    safe_prefix = bytes(buf[: last_nl + 1])
    prefix_text = safe_prefix.decode("utf-8", errors="replace")
    if len(safe_prefix) + len(notice_bytes) <= max_bytes:
        return prefix_text + notice
    return prefix_text


def _cancelled_before_start() -> ExecutionResult:
    return ExecutionResult("cancelled", None, "", "", False, "Job cancelled by operator")


def execute_argv(
    argv: list[str],
    *,
    cwd: Path,
    limits: ResourceLimits,
    on_output_chunk: Callable[[str, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    launch_lock: threading.Lock | None = None,
    confine: bool = False,
    require_confinement: bool = False,
    read_only_workdir: bool = True,
) -> ExecutionResult:
    """Execute a validated argv list with rlimits, timeout, output cap, and optional bwrap+seccomp."""
    use_bwrap = False
    if confine or require_confinement:
        probe = probe_confinement(cwd.parent if cwd.parent.is_dir() else None)
        full_confine = is_full_confinement_available(probe)
        if full_confine:
            use_bwrap = True
        elif require_confinement:
            return ExecutionResult(
                status="failed",
                exit_code=None,
                stdout="",
                stderr="",
                is_truncated=False,
                error_message="Required sandbox confinement (bwrap+seccomp) is unavailable on this host",
            )

    max_bytes = limits.max_output_bytes
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_bytes = 0
    truncated = False
    stream_truncated: dict[str, bool] = {"stdout": False, "stderr": False}
    byte_truncated: dict[str, bool] = {"stdout": False, "stderr": False}
    drain_errors: dict[str, str] = {}
    drain_failed = threading.Event()
    terminated_ev = threading.Event()
    buf_lock = threading.Lock()

    child_env = {
        **_SAFE_ENV,
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
    }
    # Order process creation against inline cancellation/shutdown. Never
    # retain the guard while waiting for the child or invoking callbacks.
    with launch_lock if launch_lock is not None else nullcontext():
        if cancel_check is not None and cancel_check():
            return _cancelled_before_start()
        seccomp_file = None
        pass_fds: tuple[int, ...] = ()
        run_argv = argv
        try:
            if use_bwrap:
                bpf_bytes = build_seccomp_bpf_bytes()
                if not bpf_bytes:
                    if require_confinement:
                        return ExecutionResult(
                            status="failed",
                            exit_code=None,
                            stdout="",
                            stderr="",
                            is_truncated=False,
                            error_message="Required sandbox confinement (bwrap+seccomp) is unavailable on this host",
                        )
                else:
                    try:
                        seccomp_file = tempfile.TemporaryFile()
                        seccomp_file.write(bpf_bytes)
                        seccomp_file.flush()
                        seccomp_file.seek(0)
                        seccomp_fd = seccomp_file.fileno()
                        os.set_inheritable(seccomp_fd, True)
                        pass_fds = (seccomp_fd,)
                    except OSError:
                        if seccomp_file is not None:
                            seccomp_file.close()
                            seccomp_file = None
                        if require_confinement:
                            return ExecutionResult(
                                status="failed",
                                exit_code=None,
                                stdout="",
                                stderr="",
                                is_truncated=False,
                                error_message="Required sandbox confinement (bwrap+seccomp) is unavailable on this host",
                            )
                        pass_fds = ()
                        seccomp_fd = None
                    if pass_fds:
                        run_argv = build_bwrap_argv(
                            argv,
                            workdir=cwd,
                            seccomp_fd=seccomp_fd,
                            read_only_workdir=read_only_workdir,
                        )
            proc = subprocess.Popen(
                run_argv,
                shell=False,
                cwd=str(cwd),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                pass_fds=pass_fds,
                preexec_fn=lambda: apply_child_rlimits(limits),
            )
        finally:
            if seccomp_file is not None:
                seccomp_file.close()

    def _drain(stream: Any, stream_name: str, target_buf: bytearray) -> None:
        nonlocal total_bytes, truncated
        if stream is None:
            return
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while True:
                chunk = stream.read1(4096) if hasattr(stream, "read1") else stream.read(4096)
                if not chunk:
                    break
                emit_text = ""
                with buf_lock:
                    remaining = max_bytes - total_bytes
                    if remaining <= 0:
                        truncated = True
                        stream_truncated[stream_name] = True
                        byte_truncated[stream_name] = True
                    else:
                        take = chunk[:remaining]
                        if len(take) < len(chunk):
                            truncated = True
                            stream_truncated[stream_name] = True
                            byte_truncated[stream_name] = True
                        target_buf.extend(take)
                        total_bytes += len(take)
                        emit_text = decoder.decode(take, final=False)
                if emit_text and on_output_chunk is not None:
                    on_output_chunk(stream_name, emit_text)

            with buf_lock:
                was_stream_trunc = stream_truncated[stream_name]
            if not was_stream_trunc and not terminated_ev.is_set() and on_output_chunk is not None:
                tail_text = decoder.decode(b"", final=True)
                if tail_text:
                    on_output_chunk(stream_name, tail_text)
        except BaseException as exc:
            # Fail closed on stream/callback exceptions without letting thread tracebacks hit stderr.
            with buf_lock:
                truncated = True
                stream_truncated[stream_name] = True
                drain_errors[stream_name] = type(exc).__name__
            drain_failed.set()
            terminated_ev.set()
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, "stdout", stdout_buf), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, "stderr", stderr_buf), daemon=True)
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + limits.wall_timeout_seconds
    timed_out = False
    cancelled = False

    while proc.poll() is None:
        if drain_failed.is_set():
            break
        if cancel_check is not None and cancel_check():
            cancelled = True
            break
        if time.monotonic() >= deadline:
            timed_out = True
            break
        drain_failed.wait(timeout=0.02)

    if timed_out or cancelled or drain_failed.is_set():
        terminated_ev.set()
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

    t_out.join(timeout=2)
    t_err.join(timeout=2)

    if drain_failed.is_set() and proc.poll() is None:
        terminated_ev.set()
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)

    with buf_lock:
        if t_out.is_alive():
            stream_truncated["stdout"] = True
            truncated = True
        if t_err.is_alive():
            stream_truncated["stderr"] = True
            truncated = True
        had_drain_error = bool(drain_errors)
        out_byte_trunc = byte_truncated["stdout"]
        err_byte_trunc = byte_truncated["stderr"]
        out_truncated = stream_truncated["stdout"]
        err_truncated = stream_truncated["stderr"]
        any_truncated = truncated or had_drain_error
        stdout_snapshot = bytearray(stdout_buf)
        stderr_snapshot = bytearray(stderr_buf)

    # poll() may report exit on its first call, skipping the cancellation loop.
    cancelled = cancelled or (cancel_check is not None and cancel_check())
    signal_terminated = (
        proc.returncode is not None
        and proc.returncode < 0
        and not (timed_out or cancelled or had_drain_error)
    )
    terminated_early = timed_out or cancelled or signal_terminated or had_drain_error
    out_incomplete = out_truncated or terminated_early
    err_incomplete = err_truncated or terminated_early
    out_notice = TRUNCATED_LINE_NOTICE if out_byte_trunc else INCOMPLETE_TERMINATION_NOTICE
    err_notice = TRUNCATED_LINE_NOTICE if err_byte_trunc else INCOMPLETE_TERMINATION_NOTICE
    stdout_text = _finalize_stream_bytes(
        stdout_snapshot, was_truncated=out_incomplete, max_bytes=max_bytes, notice=out_notice
    )
    stderr_text = _finalize_stream_bytes(
        stderr_snapshot, was_truncated=err_incomplete, max_bytes=max_bytes, notice=err_notice
    )

    if cancelled:
        return ExecutionResult(
            status="cancelled",
            exit_code=proc.returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            is_truncated=any_truncated,
            error_message="Job cancelled by operator",
            stdout_truncated=out_truncated,
            stderr_truncated=err_truncated,
            terminated_by_signal=False,
            drain_error=had_drain_error,
        )
    if timed_out:
        return ExecutionResult(
            status="timed_out",
            exit_code=proc.returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            is_truncated=any_truncated,
            error_message=f"Execution timed out after {limits.wall_timeout_seconds}s",
            stdout_truncated=out_truncated,
            stderr_truncated=err_truncated,
            terminated_by_signal=False,
            drain_error=had_drain_error,
        )
    if had_drain_error:
        return ExecutionResult(
            status="failed",
            exit_code=proc.returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            is_truncated=True,
            error_message="Output stream processing aborted safely",
            stdout_truncated=out_truncated,
            stderr_truncated=err_truncated,
            terminated_by_signal=False,
            drain_error=True,
        )

    status_str = "succeeded" if proc.returncode == 0 else "failed"
    if proc.returncode == 0:
        err_msg: str | None = None
    elif signal_terminated and proc.returncode is not None:
        err_msg = f"Process terminated by signal {-proc.returncode}"
    else:
        err_msg = f"Process exited with code {proc.returncode}"
    return ExecutionResult(
        status=status_str,
        exit_code=proc.returncode,
        stdout=stdout_text,
        stderr=stderr_text,
        is_truncated=any_truncated,
        error_message=err_msg,
        stdout_truncated=out_truncated,
        stderr_truncated=err_truncated,
        terminated_by_signal=signal_terminated,
        drain_error=False,
    )


# Fail closed: tools never run unsandboxed unless the application enables it
# from CTFFORGE_ALLOW_HOST_EXECUTION at startup.
_ALLOW_UNCONFINED = False


def set_host_execution_policy(allow_unconfined: bool) -> None:
    """Allow (or forbid) running tools without bwrap+seccomp."""
    global _ALLOW_UNCONFINED
    _ALLOW_UNCONFINED = bool(allow_unconfined)


def run_tool_job(
    *,
    tool_id: str,
    params: dict[str, Any] | None,
    blob_path: Path,
    workdir_base: Path,
    on_output_chunk: Callable[[str, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    launch_lock: threading.Lock | None = None,
) -> ExecutionResult:
    """Copy target blob into an isolated per-job workdir and run the allowlisted tool."""
    validated = validate_and_build_command(tool_id, params, target_relpath="./target_artifact")

    _ensure_private_dir(workdir_base, exist_ok=True)
    job_dir = workdir_base / f"job_{uuid.uuid4().hex}"
    _ensure_private_dir(job_dir, exist_ok=False)
    try:
        target_copy = job_dir / "target_artifact"
        if cancel_check is not None and cancel_check():
            return _cancelled_before_start()
        shutil.copyfile(blob_path, target_copy)
        os.chmod(target_copy, 0o400)
        safe_chunk_cb: Callable[[str, str], None] | None = None
        if on_output_chunk is not None:
            def _wrapped_chunk_cb(stream_name: str, chunk: str) -> None:
                on_output_chunk(
                    stream_name,
                    sanitize_job_workdir_paths(chunk, job_dir=job_dir, workdir_base=workdir_base),
                )
            safe_chunk_cb = _wrapped_chunk_cb
        res = execute_argv(
            validated.argv,
            cwd=job_dir,
            limits=validated.spec.limits,
            on_output_chunk=safe_chunk_cb,
            cancel_check=cancel_check,
            launch_lock=launch_lock,
            confine=True,
            require_confinement=validated.spec.require_confinement or not _ALLOW_UNCONFINED,
            read_only_workdir=validated.spec.read_only_workdir,
        )
        clean_stdout = sanitize_job_workdir_paths(res.stdout, job_dir=job_dir, workdir_base=workdir_base)
        clean_stderr = sanitize_job_workdir_paths(res.stderr, job_dir=job_dir, workdir_base=workdir_base)
        clean_err = (
            sanitize_job_workdir_paths(res.error_message, job_dir=job_dir, workdir_base=workdir_base)
            if res.error_message is not None
            else None
        )
        return ExecutionResult(
            status=res.status,
            exit_code=res.exit_code,
            stdout=clean_stdout,
            stderr=clean_stderr,
            is_truncated=res.is_truncated,
            error_message=clean_err,
            equivalent_cli=validated.equivalent_cli,
            normalized_params=validated.normalized_params,
            stdout_truncated=res.stdout_truncated,
            stderr_truncated=res.stderr_truncated,
            terminated_by_signal=res.terminated_by_signal,
            drain_error=res.drain_error,
        )
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)


def can_launch_tool(spec: ToolSpec, *, confinement_ok: bool) -> bool:
    """Return True when policy allows launching this tool with the current sandbox status."""
    return confinement_ok or (_ALLOW_UNCONFINED and not spec.require_confinement)


def describe_tool_state(
    spec: ToolSpec,
    probe: dict[str, object],
    *,
    confinement: dict[str, object],
) -> tuple[ToolState, str | None]:
    """Explain a ``probe_tool_version`` result as one state plus an actionable detail.

    ``ready`` means the version command ran under the enforced policy. It does not mean a job on a real
    artifact has succeeded; job history is the only evidence for that.
    """
    if probe["binary_path"] is None:
        locations = ", ".join(spec.binary_candidates)
        hint = f" Install the {spec.package_hint} package." if spec.package_hint else ""
        return "not_installed", f"Not found at {locations}.{hint}"
    if not can_launch_tool(spec, confinement_ok=is_full_confinement_available(confinement)):
        reason = confinement.get("reason") or "bwrap+seccomp probe failed"
        return "sandbox_unavailable", f"Installed, but blocked because the sandbox is unavailable: {reason}."
    if not probe["available"]:
        return "probe_failed", "Installed, but its version check did not run successfully."
    return "ready", None


def probe_tool_version(spec: ToolSpec, workdir_base: Path) -> dict[str, object]:
    """Check binary existence and version cleanly inside executor with required confinement parity."""
    binary = spec.resolve_binary() if get_offline_tool(spec.tool_id) is spec else None
    if binary is None:
        return {"available": False, "binary_path": None, "version": None}

    version_args = spec.version_args
    if spec.tool_id == "binwalk" and Path(binary).name != "binwalk3":
        version_args = ("-h",)

    must_confine = spec.require_confinement or not _ALLOW_UNCONFINED
    _ensure_private_dir(workdir_base, exist_ok=True)
    probe_dir = workdir_base / f"probe_{uuid.uuid4().hex}"
    _ensure_private_dir(probe_dir, exist_ok=True)
    try:
        try:
            res = execute_argv(
                [binary, *version_args],
                cwd=probe_dir,
                limits=ResourceLimits(cpu_seconds=3, memory_mb=512, fsize_mb=8, wall_timeout_seconds=3, max_output_bytes=8192),
                confine=True,
                require_confinement=must_confine,
                read_only_workdir=True,
            )
        except OSError:
            return {"available": False, "binary_path": binary, "version": None}
        if res.status != "succeeded" or res.exit_code != 0:
            return {"available": False, "binary_path": binary, "version": None}
        if must_confine and not is_full_confinement_available(probe_confinement(workdir_base)):
            return {"available": False, "binary_path": binary, "version": None}
        raw = [line.strip() for line in (res.stdout or res.stderr).splitlines() if line.strip()]
        ver = raw[0][:120] if raw else "installed"
        return {"available": True, "binary_path": binary, "version": ver}
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)


_SCRIPT_INTERPRETER_PATH = (
    Path(__file__).resolve().parents[1] / "engines" / "scripts" / "interpreter.py"
)


def _scrub_script_host_paths(text: str, *, run_dir: Path, workdir_base: Path) -> str:
    cleaned = sanitize_job_workdir_paths(text, job_dir=run_dir, workdir_base=workdir_base)
    if not cleaned:
        return cleaned
    host_roots = (
        Path(__file__).resolve().parents[2],
        Path(sys.prefix),
        Path(sys.base_prefix),
    )
    for variant in _build_trusted_path_variants(host_roots):
        if variant in cleaned:
            cleaned = cleaned.replace(variant, "[HOST]")
    return cleaned


def execute_safe_script(
    *,
    code: str,
    expected_sha256: str,
    workdir_base: Path,
    input_bytes: bytes = b"",
    limits: ResourceLimits | None = None,
) -> ExecutionResult:
    """Run an AST-validated, hash-bound script via the pure-data AST interpreter in an isolated subprocess."""
    actual_sha = compute_code_sha256(code)
    if actual_sha != expected_sha256:
        raise ScriptPolicyError("Script SHA-256 mismatch; approval must match exact code")
    validate_safe_python_script(code)
    if len(input_bytes) > MAX_SCRIPT_INPUT_BYTES:
        raise ScriptPolicyError(f"Script input exceeds maximum size of {MAX_SCRIPT_INPUT_BYTES} bytes")

    script_limits = limits or ResourceLimits(
        cpu_seconds=3,
        memory_mb=512,
        fsize_mb=1,
        wall_timeout_seconds=5,
        max_output_bytes=65_536,
        nofile_limit=64,
    )

    _ensure_private_dir(workdir_base, exist_ok=True)
    run_dir = workdir_base / f"job_{uuid.uuid4().hex}"
    _ensure_private_dir(run_dir, exist_ok=False)
    try:
        input_path = run_dir / "input.bin"
        input_path.write_bytes(input_bytes)
        os.chmod(input_path, 0o400)

        script_path = run_dir / "safe_script.py"
        script_path.write_text(code, encoding="utf-8")
        os.chmod(script_path, 0o400)

        res = execute_argv(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-u",
                str(_SCRIPT_INTERPRETER_PATH),
                "./safe_script.py",
                "./input.bin",
            ],
            cwd=run_dir,
            limits=script_limits,
        )
        clean_stdout = _scrub_script_host_paths(res.stdout, run_dir=run_dir, workdir_base=workdir_base)
        clean_stderr = _scrub_script_host_paths(res.stderr, run_dir=run_dir, workdir_base=workdir_base)
        clean_err = (
            _scrub_script_host_paths(res.error_message, run_dir=run_dir, workdir_base=workdir_base)
            if res.error_message is not None
            else None
        )
        return ExecutionResult(
            status=res.status,
            exit_code=res.exit_code,
            stdout=clean_stdout,
            stderr=clean_stderr,
            is_truncated=res.is_truncated,
            error_message=clean_err,
            equivalent_cli="ctfforge-safe-ast-interpreter ./safe_script.py ./input.bin",
            normalized_params={"sha256": actual_sha, "input_bytes": len(input_bytes)},
            stdout_truncated=res.stdout_truncated,
            stderr_truncated=res.stderr_truncated,
            terminated_by_signal=res.terminated_by_signal,
            drain_error=res.drain_error,
        )
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
