"""Content-addressed blob storage with filename sanitization, limits, and symlink safety."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import secrets
import stat
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import magic
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\-]+")
_QUOTA_LOCKS_GUARD = threading.Lock()
_CHALLENGE_QUOTA_LOCKS: dict[object, threading.Lock] = {}


def get_challenge_quota_lock(challenge_id: object) -> threading.Lock:
    """Return a shared per-challenge lock protecting the 200 MB storage quota across uploads and extractions."""
    with _QUOTA_LOCKS_GUARD:
        lock = _CHALLENGE_QUOTA_LOCKS.get(challenge_id)
        if lock is None:
            lock = threading.Lock()
            _CHALLENGE_QUOTA_LOCKS[challenge_id] = lock
        return lock


@dataclass(frozen=True)
class StoredBlob:
    original_filename: str
    sha256: str
    md5: str
    sha1: str
    size_bytes: int
    detected_mime: str
    magic_description: str
    storage_relpath: str


@dataclass(frozen=True)
class StagedUpload:
    original_filename: str
    sha256: str
    md5: str
    sha1: str
    size_bytes: int
    detected_mime: str
    magic_description: str
    storage_relpath: str
    tmp_path: Path


def sanitize_filename(raw_name: str | None) -> str:
    """Strip path traversal, null bytes, and unsafe characters from an uploaded filename."""
    if not raw_name:
        return "uploaded.bin"
    cleaned = raw_name.replace("\x00", "").replace("\\", "/")
    base = cleaned.split("/")[-1].strip()
    base = base.lstrip(".")
    base = _UNSAFE_FILENAME_RE.sub("_", base).strip("_")
    if not base or base in (".", ".."):
        return "uploaded.bin"
    return base[:180]


def redact_artifact_filename(
    raw_name: str | None,
    *,
    custom_regex: str | None = None,
    fallback: str = "uploaded.bin",
    display_only: bool = False,
) -> str:
    """Mask names before path cleanup. Only UI labels may use the starred sentinel."""
    if not raw_name:
        return fallback
    from engines.flags import redact_flags_in_text, scrub_normalized_filename

    # Path separators can be part of the sensitive match itself. Discarding
    # the directory first could leave an unrecognizable suffix in the label.
    original = redact_flags_in_text(raw_name, custom_regex=custom_regex)
    cleaned = original.replace("\x00", "").replace("\\", "/")
    base = cleaned.split("/")[-1].strip()
    redacted = redact_flags_in_text(base, custom_regex=custom_regex)
    if display_only and "***REDACTED***" in redacted:
        return "***REDACTED***"
    safe = scrub_normalized_filename(sanitize_filename(redacted))
    if safe == "uploaded.bin" and fallback != "uploaded.bin" and redacted.strip() != "uploaded.bin":
        return sanitize_filename(fallback)
    return safe


def sanitize_download_filename(raw_name: str | None, *, fallback: str = "artifact.bin") -> str:
    """Sanitize a filename strictly for HTTP Content-Disposition attachment headers (no CRLF/quotes/paths)."""
    safe_fallback = re.sub(r"\.{2,}", ".", sanitize_filename(fallback))
    if not raw_name:
        return safe_fallback
    stripped_ctrl = "".join(
        ch for ch in raw_name if ch not in ("\r", "\n", "\x00", '"', "'", ";") and 32 <= ord(ch) < 127
    )
    candidate = re.sub(r"\.{2,}", ".", sanitize_filename(stripped_ctrl)).lstrip(".")
    if not candidate or (candidate == "uploaded.bin" and stripped_ctrl.strip() != "uploaded.bin"):
        return safe_fallback
    return candidate


def build_safe_attachment_headers(
    raw_name: str | None,
    *,
    fallback: str = "artifact.bin",
    custom_regex: str | None = None,
) -> dict[str, str]:
    """Build hardened attachment download headers preventing MIME sniffing, caching, and header injection."""
    redacted_name = (
        redact_artifact_filename(raw_name, custom_regex=custom_regex, fallback=fallback)
        if raw_name
        else raw_name
    )
    safe_name = sanitize_download_filename(redacted_name, fallback=fallback)
    return {
        "Content-Disposition": f'attachment; filename="{safe_name}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }


def detect_magic(head_bytes: bytes, *, custom_regex: str | None = None) -> tuple[str, str]:
    """Inspect magic bytes via libmagic without trusting client Content-Type."""
    try:
        from engines.flags import redact_flags_in_text

        mime = magic.from_buffer(head_bytes, mime=True) or "application/octet-stream"
        raw_desc = magic.from_buffer(head_bytes, mime=False) or "data"
        desc = redact_flags_in_text(raw_desc, custom_regex=custom_regex)
        return mime[:128], desc[:500]
    except Exception:
        return "application/octet-stream", "data"


def resolve_blob_path(storage_dir: Path, storage_relpath: str) -> Path:
    """Safely resolve a stored blob path, rejecting traversal or symlinks."""
    if not storage_relpath or storage_relpath.startswith("/") or ".." in Path(storage_relpath).parts:
        raise ValueError("Unsafe blob path")

    base = storage_dir.resolve()
    target = (base / storage_relpath)

    # Check every existing segment between base and target for symlinks before resolving
    cur = base
    for part in Path(storage_relpath).parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("Symlinks are prohibited in blob storage")

    resolved = target.resolve()
    if not resolved.is_relative_to(base):
        raise ValueError("Blob path escaped storage directory")
    if not resolved.is_file():
        raise FileNotFoundError("Stored blob missing")
    return resolved


def _ensure_owner_dir(path: Path) -> None:
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid storage directory",
            )
    else:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        st = os.lstat(path)
        if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid():
            os.chmod(path, 0o700)
    except OSError:
        pass


@contextmanager
def blob_publish_lock(storage_dir: Path) -> Iterator[None]:
    """Acquire an exclusive cross-process POSIX file lock for blob promotion/cleanup."""
    tmp_dir = storage_dir / ".tmp"
    _ensure_owner_dir(tmp_dir)
    lock_path = tmp_dir / ".blob_publish.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


async def stream_upload_to_temp(
    upload: UploadFile,
    *,
    storage_dir: Path,
    max_file_bytes: int,
    existing_challenge_bytes: int,
    max_challenge_bytes: int,
    custom_regex: str | None = None,
) -> StagedUpload:
    """Stream an UploadFile into a private 0600 temp file before quota validation/promotion."""
    safe_name = redact_artifact_filename(upload.filename, custom_regex=custom_regex)
    tmp_dir = storage_dir / ".tmp"
    _ensure_owner_dir(tmp_dir)
    tmp_path = tmp_dir / f"upload_{secrets.token_hex(16)}.part"

    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    sha256_h = hashlib.sha256()
    head = bytearray()
    total_bytes = 0

    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = await upload.read(256 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_file_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"File exceeds {max_file_bytes} byte limit",
                    )
                if existing_challenge_bytes + total_bytes > max_challenge_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"Challenge storage quota ({max_challenge_bytes} bytes) exceeded",
                    )
                if len(head) < 8192:
                    needed = 8192 - len(head)
                    head.extend(chunk[:needed])
                md5_h.update(chunk)
                sha1_h.update(chunk)
                sha256_h.update(chunk)
                out.write(chunk)

        if total_bytes == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty",
            )

        sha256_hex = sha256_h.hexdigest()
        relpath = f"{sha256_hex[:2]}/{sha256_hex}"
        mime, desc = detect_magic(bytes(head), custom_regex=custom_regex)
        return StagedUpload(
            original_filename=safe_name,
            sha256=sha256_hex,
            md5=md5_h.hexdigest(),
            sha1=sha1_h.hexdigest(),
            size_bytes=total_bytes,
            detected_mime=mime,
            magic_description=desc,
            storage_relpath=relpath,
            tmp_path=tmp_path,
        )
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def publish_staged_blob_locked(staged: StagedUpload, storage_dir: Path) -> tuple[StoredBlob, bool]:
    """Promote staged upload into content-addressed storage. Caller must hold blob_publish_lock."""
    dest_dir = storage_dir / staged.sha256[:2]
    _ensure_owner_dir(dest_dir)
    if dest_dir.is_symlink():
        staged.tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid blob storage directory",
        )
    dest_path = dest_dir / staged.sha256
    if dest_path.is_symlink():
        staged.tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid blob destination",
        )

    created_new = False
    if not dest_path.exists():
        os.chmod(staged.tmp_path, 0o600)
        os.replace(staged.tmp_path, dest_path)
        os.chmod(dest_path, 0o600)
        created_new = True
    else:
        staged.tmp_path.unlink(missing_ok=True)

    return (
        StoredBlob(
            original_filename=staged.original_filename,
            sha256=staged.sha256,
            md5=staged.md5,
            sha1=staged.sha1,
            size_bytes=staged.size_bytes,
            detected_mime=staged.detected_mime,
            magic_description=staged.magic_description,
            storage_relpath=staged.storage_relpath,
        ),
        created_new,
    )


def cleanup_unreferenced_blob_in_lock(
    db: Session,
    storage_dir: Path,
    relpath: str,
    *,
    sha256_hex: str | None = None,
) -> bool:
    """Unlink a shared final blob only if zero DB rows reference it (caller holds blob_publish_lock)."""
    from app.db.models import ChallengeFile, JobArtifact

    cf_cond = (
        or_(ChallengeFile.storage_relpath == relpath, ChallengeFile.sha256 == sha256_hex)
        if sha256_hex
        else (ChallengeFile.storage_relpath == relpath)
    )
    art_cond = (
        or_(JobArtifact.storage_relpath == relpath, JobArtifact.sha256 == sha256_hex)
        if sha256_hex
        else (JobArtifact.storage_relpath == relpath)
    )
    file_refs = db.scalar(select(func.count()).select_from(ChallengeFile).where(cf_cond)) or 0
    art_refs = db.scalar(select(func.count()).select_from(JobArtifact).where(art_cond)) or 0
    if file_refs == 0 and art_refs == 0:
        try:
            blob_path = resolve_blob_path(storage_dir, relpath)
            blob_path.unlink(missing_ok=True)
            return True
        except Exception:
            return False
    return False


async def stream_store_upload(
    upload: UploadFile,
    *,
    storage_dir: Path,
    max_file_bytes: int,
    existing_challenge_bytes: int,
    max_challenge_bytes: int,
    custom_regex: str | None = None,
) -> StoredBlob:
    """Stream an UploadFile directly into locked content-addressed storage."""
    staged = await stream_upload_to_temp(
        upload,
        storage_dir=storage_dir,
        max_file_bytes=max_file_bytes,
        existing_challenge_bytes=existing_challenge_bytes,
        max_challenge_bytes=max_challenge_bytes,
        custom_regex=custom_regex,
    )
    with blob_publish_lock(storage_dir):
        stored, _ = publish_staged_blob_locked(staged, storage_dir)
    return stored


def read_hex_slice(blob_path: Path, offset: int, limit: int) -> dict[str, object]:
    """Read a bounded hex/ASCII page from a stored blob."""
    total_size = blob_path.stat().st_size
    with open(blob_path, "rb") as f:
        f.seek(offset)
        chunk = f.read(limit)

    lines: list[dict[str, object]] = []
    for rel in range(0, len(chunk), 16):
        row = chunk[rel : rel + 16]
        hex_bytes = " ".join(f"{b:02x}" for b in row)
        ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(
            {
                "offset": offset + rel,
                "offset_hex": f"0x{offset + rel:08x}",
                "hex": hex_bytes,
                "ascii": ascii_repr,
            }
        )

    return {
        "offset": offset,
        "limit": limit,
        "total_size": total_size,
        "bytes_returned": len(chunk),
        "lines": lines,
    }
