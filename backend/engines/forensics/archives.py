"""Controlled, chunk-counted, non-recursive archive inspection and safe extraction."""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import re
import stat
import struct
import sys
import tarfile
import time
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

from app.uploads.storage import detect_magic
from engines.forensics.redaction import (
    redact_flags_in_bytes,
    redact_forensics_text,
    sanitize_forensics_filename,
)
from engines.flags import compile_safe_flag_regex, extract_flag_candidates

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover
    _zstd = None  # type: ignore[assignment]

try:
    from compression import zstd as _stdlib_zstd
    from compression.zstd import ZstdError as _StdlibZstdError
except ImportError:  # pragma: no cover
    _stdlib_zstd = None  # type: ignore[assignment]
    _StdlibZstdError = None  # type: ignore[assignment, misc]

_ZSTD_ERRORS: tuple[type[BaseException], ...] = tuple(
    err_cls
    for err_cls in (
        getattr(_zstd, "ZstdError", None) if _zstd is not None else None,
        _StdlibZstdError,
    )
    if isinstance(err_cls, type)
)

MAX_ARCHIVE_DEPTH = 1
MAX_INSPECT_ENTRIES = 500
MAX_SCAN_HEADERS = 5_000
MAX_MEMBER_NAME_BYTES = 64 * 1024
MAX_ARCHIVE_NAME_BYTES = 2 * 1024 * 1024
MAX_ZIP_EXTRA_BYTES = 2 * 1024 * 1024
MAX_EXTRACT_ENTRIES = 32
MAX_SKIPPED_ENTRIES = 128
MAX_ENTRY_EXTRACT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_TOTAL_EXTRACT_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_EXPANSION_RATIO = 100.0
# Permits standard 10,240-byte POSIX TAR record padding on tiny valid archives while catching small bombs
_RATIO_ENFORCE_THRESHOLD_BYTES = 16_384
_STREAM_CHUNK_BYTES = 8_192
MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES = 32 * 1024 * 1024  # 32 MiB dictionary cap (FINAL-AUDIT-04)
MAX_ZSTD_DECOMPRESS_WINDOW_BYTES = MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES  # 32 MiB window cap (POST-R6-AUDIT-05)
MAX_CONCAT_STREAMS = 1_024
MAX_CONSECUTIVE_EMPTY_STREAMS = 64
MAX_XZ_CONCAT_STREAMS = MAX_CONCAT_STREAMS
MAX_XZ_CONSECUTIVE_EMPTY_STREAMS = MAX_CONSECUTIVE_EMPTY_STREAMS
MAX_TAR_METADATA_CHAIN_DEPTH = 16
MAX_TAR_METADATA_BLOCK_BYTES = 262_144
MAX_TAR_TOTAL_METADATA_BLOCKS = MAX_SCAN_HEADERS * 2
MAX_TAR_SPARSE_EXTENDED_BLOCKS = 64
MAX_TAR_SPARSE_EXTENTS = 21 * MAX_TAR_SPARSE_EXTENDED_BLOCKS
MAX_TAR_DECLARED_SIZE_BYTES = 1 << 62

_ALLOWED_ZIP_COMPRESS_TYPES = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
    }
)
_TAR_METADATA_TYPES = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    }
)


def _ratio_exceeded(num_bytes: int, denom_bytes: int, limit: float = MAX_EXPANSION_RATIO) -> bool:
    """Overflow-safe integer ratio comparison (``num_bytes / max(1, denom_bytes) > limit``)."""
    return num_bytes > int(limit) * max(1, denom_bytes)


def _aggregate_ratio_exceeded(total_bytes: int, disk_bytes: int) -> bool:
    """True when aggregate decompressed bytes exceed the 100:1 ratio of on-disk archive bytes (P6B-AUDIT-04).

    Unlike the per-entry gate, small members individually below ``_RATIO_ENFORCE_THRESHOLD_BYTES`` still count
    toward this aggregate, so many tiny high-ratio entries cannot each slip under the per-entry exemption.
    """
    return (
        total_bytes > _RATIO_ENFORCE_THRESHOLD_BYTES
        and _ratio_exceeded(total_bytes, disk_bytes)
    )

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class UnsupportedArchiveFormatError(ValueError):
    """Raised when a file is not a supported safe offline archive container."""


class _ArchiveStreamLimitError(Exception):
    """Internal fail-closed abort when a compressed stream exceeds byte, ratio, or time bounds."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


_MAX_TAR_PAX_KEYS = 1_024
_MAX_TAR_PAX_BYTES = 262_144


def _normalize_utf8_text(text: str) -> str:
    """Replace any lone surrogates (e.g. from surrogateescape) with U+FFFD so UTF-8 encoding never fails."""
    return text.encode("utf-8", errors="replace").decode("utf-8")


@dataclass(frozen=True)
class _ZipCdEntry:
    """Lightweight ZIP Central Directory entry parsed in bounded streaming mode."""

    filename: str
    flag_bits: int
    compress_type: int
    CRC: int
    compress_size: int
    file_size: int
    external_attr: int
    header_offset: int

    def is_dir(self) -> bool:
        return self.filename.endswith("/")


def _scan_zip_cd_bounded(
    source: Path | bytes,
    *,
    max_headers: int = MAX_SCAN_HEADERS,
    deadline: float | None = None,
) -> tuple[list[_ZipCdEntry], int, bool, bool]:
    """Stream-parse up to ``max_headers`` ZIP Central Directory entries without materializing ``ZipFile.infolist()``."""
    fh: Any = open(source, "rb") if isinstance(source, Path) else io.BytesIO(source)
    try:
        fh.seek(0, io.SEEK_END)
        total_len = fh.tell()
        if total_len < 22:
            raise zipfile.BadZipFile("File is not a zip file")
        tail_len = min(total_len, 65_557)
        fh.seek(total_len - tail_len)
        tail = fh.read(tail_len)

        last_sig = tail.rfind(b"PK\x05\x06")
        eocd_rel = -1
        if last_sig != -1 and last_sig + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, last_sig + 20)[0]
            if last_sig + 22 + comment_len == len(tail):
                eocd_rel = last_sig
        if eocd_rel == -1:
            raise zipfile.BadZipFile("File is not a zip file")

        eocd_abs = (total_len - tail_len) + eocd_rel
        _d1, _d2, _de, total_entries, cd_size, cd_offset, _cl = struct.unpack_from(
            "<HHHHIIH", tail, eocd_rel + 4
        )
        if _d1 or _d2 or _de != total_entries:
            raise zipfile.BadZipFile("Inconsistent or multi-disk ZIP directory")
        cd_end = eocd_abs
        concat = max(0, eocd_abs - (cd_offset + cd_size))
        if eocd_abs >= 20:
            fh.seek(eocd_abs - 20)
            loc = fh.read(20)
            if len(loc) == 20 and loc[:4] == b"PK\x06\x07":
                zip64_off = struct.unpack_from("<Q", loc, 8)[0]
                z64_hdr = b""
                if 0 <= zip64_off <= eocd_abs - 56:
                    fh.seek(zip64_off)
                    z64_hdr = fh.read(56)
                if (len(z64_hdr) < 56 or z64_hdr[:4] != b"PK\x06\x06") and eocd_abs >= 76:
                    fh.seek(eocd_abs - 76)
                    cand_hdr = fh.read(56)
                    if len(cand_hdr) == 56 and cand_hdr[:4] == b"PK\x06\x06":
                        z64_hdr = cand_hdr
                if len(z64_hdr) == 56 and z64_hdr[:4] == b"PK\x06\x06":
                    cd_end = eocd_abs - 76
                    total_entries, cd_size, cd_offset = struct.unpack_from("<QQQ", z64_hdr, 32)
                    concat = max(0, (eocd_abs - 76) - (cd_offset + cd_size)) if eocd_abs >= 76 else 0
                else:
                    raise zipfile.BadZipFile("Invalid ZIP64 directory")

        if cd_size < 0 or cd_offset < 0 or (cd_offset + cd_size) > eocd_abs:
            raise zipfile.BadZipFile("Bad ZIP Central Directory bounds")
        cd_start = cd_offset + concat
        if cd_start < 0 or (cd_start + cd_size) != cd_end:
            raise zipfile.BadZipFile("Invalid ZIP Central Directory offset")
        if total_entries > max_headers:
            return [], total_entries, True, False

        fh.seek(cd_start)
        entries: list[_ZipCdEntry] = []
        bytes_read = 0
        name_bytes = extra_bytes = 0
        ranges: list[tuple[int, int]] = []
        truncated = total_entries > max_headers
        budget_exhausted = False

        while bytes_read + 46 <= cd_size:
            if deadline is not None and time.monotonic() >= deadline:
                budget_exhausted = True
                truncated = True
                break
            hdr = fh.read(46)
            if len(hdr) < 46 or hdr[:4] != b"PK\x01\x02":
                raise zipfile.BadZipFile("Malformed ZIP Central Directory header")
            bytes_read += 46
            flag_bits, compress_type = struct.unpack_from("<HH", hdr, 8)
            crc32_val, comp_sz, file_sz = struct.unpack_from("<III", hdr, 16)
            fname_len, extra_len, cmt_len = struct.unpack_from("<HHH", hdr, 28)
            ext_attr, hdr_off = struct.unpack_from("<II", hdr, 38)
            var_len = fname_len + extra_len + cmt_len
            extra_bytes += extra_len
            if extra_bytes > MAX_ZIP_EXTRA_BYTES or bytes_read + var_len > cd_size:
                raise zipfile.BadZipFile("Malformed ZIP Central Directory entry length")
            if len(entries) >= max_headers:
                truncated = True
                break
            var_data = fh.read(var_len)
            if len(var_data) < var_len:
                raise zipfile.BadZipFile("Truncated ZIP Central Directory entry")
            bytes_read += var_len

            raw_fname = var_data[:fname_len]
            extra = var_data[fname_len : fname_len + extra_len]
            enc = "utf-8" if (flag_bits & 0x800) else "cp437"
            fname = _normalize_utf8_text(raw_fname.decode(enc, errors="replace"))
            raw_crc = zlib.crc32(raw_fname) & 0xFFFFFFFF

            ex_pos = 0
            while ex_pos + 4 <= len(extra):
                if deadline is not None and time.monotonic() >= deadline:
                    return entries, max(total_entries, len(entries)), True, True
                ex_id, ex_sz = struct.unpack_from("<HH", extra, ex_pos)
                ex_pos += 4
                if ex_pos + ex_sz > len(extra):
                    raise zipfile.BadZipFile("Truncated ZIP extra field")
                if ex_id == 0x0001 and (
                    file_sz == 0xFFFFFFFF or comp_sz == 0xFFFFFFFF or hdr_off == 0xFFFFFFFF
                ):
                    z_pos = 0
                    if file_sz == 0xFFFFFFFF and z_pos + 8 <= ex_sz:
                        file_sz = struct.unpack_from("<Q", extra, ex_pos + z_pos)[0]
                        z_pos += 8
                    if comp_sz == 0xFFFFFFFF and z_pos + 8 <= ex_sz:
                        comp_sz = struct.unpack_from("<Q", extra, ex_pos + z_pos)[0]
                        z_pos += 8
                    if hdr_off == 0xFFFFFFFF and z_pos + 8 <= ex_sz:
                        hdr_off = struct.unpack_from("<Q", extra, ex_pos + z_pos)[0]
                        z_pos += 8
                elif ex_id == 0x7075 and ex_sz >= 5:
                    u_ver, u_crc = struct.unpack_from("<BI", extra, ex_pos)
                    # Never let a later alias erase an unsafe original or
                    # an earlier unsafe alias. All consumers inspect this name.
                    if u_ver == 1 and raw_crc == u_crc and validate_archive_member_path(fname) is None:
                        fname = _normalize_utf8_text(
                            extra[ex_pos + 5 : ex_pos + ex_sz].decode("utf-8", errors="replace")
                        )
                ex_pos += ex_sz
            if ex_pos != len(extra):
                raise zipfile.BadZipFile("Incomplete ZIP extra field")
            encoded_len = len(fname.encode("utf-8"))
            name_bytes += max(fname_len, encoded_len)
            if encoded_len > MAX_MEMBER_NAME_BYTES or name_bytes > MAX_ARCHIVE_NAME_BYTES:
                raise zipfile.BadZipFile("ZIP filename budget exceeded")

            # Match the original bytes even if a Unicode extra field changes the display label.
            local_offset = hdr_off + concat
            if local_offset + 30 > cd_start:
                raise zipfile.BadZipFile("Invalid ZIP local file offset")
            fh.seek(local_offset)
            local = fh.read(30)
            if len(local) != 30 or local[:4] != b"PK\x03\x04":
                raise zipfile.BadZipFile("Invalid ZIP local header")
            local_len, local_extra = struct.unpack_from("<HH", local, 26)
            end = local_offset + 30 + local_len + local_extra + comp_sz
            if (
                struct.unpack_from("<HH", local, 6) != (flag_bits, compress_type)
                or local_len != fname_len
                or end > cd_start
                or fh.read(local_len) != raw_fname
            ):
                raise zipfile.BadZipFile("ZIP local/central header mismatch")
            ranges.append((local_offset, end))
            fh.seek(cd_start + bytes_read)

            entries.append(
                _ZipCdEntry(
                    filename=fname,
                    flag_bits=flag_bits,
                    compress_type=compress_type,
                    CRC=crc32_val,
                    compress_size=comp_sz,
                    file_size=file_sz,
                    external_attr=ext_attr,
                    header_offset=hdr_off + concat,
                )
            )

        if not truncated:
            if bytes_read != cd_size or len(entries) != total_entries:
                raise zipfile.BadZipFile("Inconsistent ZIP directory size or count")
            ranges.sort()
            if any(left[1] > right[0] for left, right in zip(ranges, ranges[1:])):
                raise zipfile.BadZipFile("Overlapping ZIP members")
        return entries, max(total_entries, len(entries)), truncated, budget_exhausted
    finally:
        fh.close()


class _BoundedTarInfo(tarfile.TarInfo):
    """TarInfo subclass enforcing metadata chain depth, block size, sparse bounds, and deadlines."""

    _default_deadline: float | None = None

    @staticmethod
    def _check_deadline(tarfile_obj: Any, fallback: float | None) -> None:
        eff_deadline = getattr(tarfile_obj, "_ctfforge_deadline", fallback)
        if eff_deadline is not None and time.monotonic() >= eff_deadline:
            raise _ArchiveStreamLimitError("aborted_cooperative_budget")

    @staticmethod
    def _parse_sparse_int(raw: bytes | str) -> int:
        text = raw.decode("ascii") if isinstance(raw, bytes) else raw
        stripped = text.strip()
        if not stripped or len(stripped) > 64:
            raise tarfile.SubsequentHeaderError("Malformed GNU sparse integer field")
        val = int(stripped)
        if val < 0 or val > MAX_TAR_DECLARED_SIZE_BYTES:
            raise tarfile.SubsequentHeaderError("GNU sparse offset or length exceeds safety limit")
        return val

    @staticmethod
    def _check_pax_bounds(pax: dict[Any, Any] | None) -> None:
        if not pax:
            return
        if len(pax) > _MAX_TAR_PAX_KEYS:
            raise tarfile.SubsequentHeaderError("TAR PAX headers exceed key count limit")
        pax_bytes = sum(len(k.encode("utf-8")) + len(v.encode("utf-8")) for k, v in pax.items())
        if pax_bytes > _MAX_TAR_PAX_BYTES:
            raise tarfile.SubsequentHeaderError("TAR PAX headers exceed byte size limit")

    def _proc_member(self, tarfile_obj: Any) -> tarfile.TarInfo:
        self._check_deadline(tarfile_obj, self._default_deadline)
        # Python 3.12 lacks TarFile(stream=True). Only the current member is needed.
        if sys.version_info < (3, 13):
            tarfile_obj.members.clear()
        self._check_pax_bounds(getattr(tarfile_obj, "pax_headers", None))
        if self.size < 0 or self.size > MAX_TAR_DECLARED_SIZE_BYTES:
            raise tarfile.SubsequentHeaderError("TAR member declared size out of range")
        if self.type in _TAR_METADATA_TYPES:
            if self.size > MAX_TAR_METADATA_BLOCK_BYTES:
                raise tarfile.SubsequentHeaderError(
                    "TAR extended metadata block exceeds safety limit"
                )
            depth = getattr(tarfile_obj, "_ctfforge_meta_depth", 0)
            if depth >= MAX_TAR_METADATA_CHAIN_DEPTH:
                raise tarfile.SubsequentHeaderError(
                    "Excessive chained TAR metadata headers"
                )
            total_blocks = getattr(tarfile_obj, "_ctfforge_meta_blocks", 0) + 1
            if total_blocks > MAX_TAR_TOTAL_METADATA_BLOCKS:
                raise tarfile.SubsequentHeaderError(
                    "Excessive TAR metadata header blocks"
                )
            tarfile_obj._ctfforge_meta_blocks = total_blocks
            tarfile_obj._ctfforge_meta_depth = depth + 1
            try:
                member = super()._proc_member(tarfile_obj)
            finally:
                tarfile_obj._ctfforge_meta_depth = depth
        else:
            member = super()._proc_member(tarfile_obj)
        if member.size < 0 or member.size > MAX_TAR_DECLARED_SIZE_BYTES:
            raise tarfile.SubsequentHeaderError("TAR member declared size exceeds safety limit")
        self._check_pax_bounds(getattr(member, "pax_headers", None))
        self._check_pax_bounds(getattr(tarfile_obj, "pax_headers", None))
        if not getattr(tarfile_obj, "_ctfforge_meta_depth", 0):
            # Count the final name once per member, including inherited global PAX paths.
            name_bytes = len(member.name.encode("utf-8", errors="replace"))
            total = getattr(tarfile_obj, "_ctfforge_name_bytes", 0) + name_bytes
            if name_bytes > MAX_MEMBER_NAME_BYTES or total > MAX_ARCHIVE_NAME_BYTES:
                raise tarfile.SubsequentHeaderError("TAR filename budget exceeded")
            tarfile_obj._ctfforge_name_bytes = total
        return member

    def _proc_sparse(self, tarfile_obj: Any) -> tarfile.TarInfo:
        structs, isextended, origsize = self._sparse_structs
        del self._sparse_structs
        blocks_read = 0
        while isextended:
            blocks_read += 1
            if blocks_read > MAX_TAR_SPARSE_EXTENDED_BLOCKS:
                raise tarfile.SubsequentHeaderError("Excessive GNU sparse TAR header blocks")
            self._check_deadline(tarfile_obj, self._default_deadline)
            buf = tarfile_obj.fileobj.read(tarfile.BLOCKSIZE)
            if len(buf) < tarfile.BLOCKSIZE:
                raise tarfile.SubsequentHeaderError("Truncated GNU sparse TAR header")
            pos = 0
            for _ in range(21):
                try:
                    offset = tarfile.nti(buf[pos : pos + 12])  # type: ignore[attr-defined]
                    numbytes = tarfile.nti(buf[pos + 12 : pos + 24])  # type: ignore[attr-defined]
                except ValueError:
                    break
                if offset and numbytes:
                    if len(structs) >= MAX_TAR_SPARSE_EXTENTS:
                        raise tarfile.SubsequentHeaderError("Excessive GNU sparse TAR extents")
                    structs.append((offset, numbytes))
                pos += 24
            isextended = bool(buf[504])
        if origsize < 0 or origsize > MAX_TAR_DECLARED_SIZE_BYTES:
            raise tarfile.SubsequentHeaderError("GNU sparse original size exceeds safety limit")
        self.sparse = structs
        self.offset_data = tarfile_obj.fileobj.tell()
        tarfile_obj.offset = self.offset_data + self._block(self.size)
        self.size = origsize
        return self

    def _proc_gnusparse_00(self, next_info: tarfile.TarInfo, raw_headers: Any) -> None:
        offsets: list[int] = []
        numbytes: list[int] = []
        for _, keyword, value in raw_headers:
            if keyword == b"GNU.sparse.offset":
                if len(offsets) >= MAX_TAR_SPARSE_EXTENTS:
                    raise tarfile.SubsequentHeaderError("Excessive GNU sparse 0.0 extents")
                try:
                    offsets.append(self._parse_sparse_int(value))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise tarfile.SubsequentHeaderError("Invalid GNU sparse 0.0 offset") from exc
            elif keyword == b"GNU.sparse.numbytes":
                if len(numbytes) >= MAX_TAR_SPARSE_EXTENTS:
                    raise tarfile.SubsequentHeaderError("Excessive GNU sparse 0.0 extents")
                try:
                    numbytes.append(self._parse_sparse_int(value))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise tarfile.SubsequentHeaderError("Invalid GNU sparse 0.0 length") from exc
        next_info.sparse = list(zip(offsets, numbytes))

    def _proc_gnusparse_01(self, next_info: tarfile.TarInfo, pax_headers: dict[str, str]) -> None:
        raw_map = pax_headers.get("GNU.sparse.map", "")
        parts = raw_map.split(",", MAX_TAR_SPARSE_EXTENTS * 2 + 1)
        if len(parts) > MAX_TAR_SPARSE_EXTENTS * 2:
            raise tarfile.SubsequentHeaderError("Excessive GNU sparse 0.1 map entries")
        sparse: list[int] = []
        for token in parts:
            try:
                sparse.append(self._parse_sparse_int(token))
            except ValueError as exc:
                raise tarfile.SubsequentHeaderError("Invalid GNU sparse 0.1 map entry") from exc
        next_info.sparse = list(zip(sparse[::2], sparse[1::2]))

    def _proc_gnusparse_10(
        self,
        next_info: tarfile.TarInfo,
        pax_headers: dict[str, str],
        tarfile_obj: Any,
    ) -> None:
        del pax_headers
        self._check_deadline(tarfile_obj, self._default_deadline)
        buf = tarfile_obj.fileobj.read(tarfile.BLOCKSIZE)
        if not buf or b"\n" not in buf:
            raise tarfile.SubsequentHeaderError("Malformed or truncated GNU sparse 1.0 map")
        raw_fields, buf = buf.split(b"\n", 1)
        try:
            fields = self._parse_sparse_int(raw_fields)
        except ValueError as exc:
            raise tarfile.SubsequentHeaderError("Invalid GNU sparse 1.0 field count") from exc
        if fields > MAX_TAR_SPARSE_EXTENTS:
            raise tarfile.SubsequentHeaderError("Excessive GNU sparse 1.0 extent count")
        sparse: list[int] = []
        blocks_read = 1
        target_nums = fields * 2
        while len(sparse) < target_nums:
            while b"\n" not in buf:
                blocks_read += 1
                if blocks_read > MAX_TAR_SPARSE_EXTENDED_BLOCKS + 16:
                    raise tarfile.SubsequentHeaderError("Excessive GNU sparse 1.0 header blocks")
                self._check_deadline(tarfile_obj, self._default_deadline)
                chunk = tarfile_obj.fileobj.read(tarfile.BLOCKSIZE)
                if len(chunk) < tarfile.BLOCKSIZE:
                    raise tarfile.SubsequentHeaderError("Truncated GNU sparse 1.0 map")
                buf += chunk
            raw_num, buf = buf.split(b"\n", 1)
            try:
                sparse.append(self._parse_sparse_int(raw_num))
            except ValueError as exc:
                raise tarfile.SubsequentHeaderError("Invalid GNU sparse 1.0 entry") from exc
        next_info.offset_data = tarfile_obj.fileobj.tell()
        next_info.sparse = list(zip(sparse[::2], sparse[1::2]))


def make_bounded_tarinfo_cls(deadline: float | None) -> type[tarfile.TarInfo]:
    """Build a request-scoped TarInfo subclass carrying ``deadline`` into TarFile.__init__."""

    class _ScopedBoundedTarInfo(_BoundedTarInfo):
        _default_deadline = deadline

    return _ScopedBoundedTarInfo


def _read_zip_lzma_header(
    fh: Any,
    info: zipfile.ZipInfo,
) -> tuple[bytes, int]:
    """Read and validate the ZIP_LZMA (method 14) property header using an already-open seekable stream."""
    if info.header_offset < 0:
        raise zipfile.BadZipFile("Invalid ZIP local header offset")
    fh.seek(info.header_offset)
    lh = fh.read(30)
    if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
        raise zipfile.BadZipFile("Invalid ZIP local file header")
    fname_len, extra_len = struct.unpack_from("<HH", lh, 26)
    fh.seek(info.header_offset + 30 + fname_len + extra_len)
    lz_hdr = fh.read(4)
    if len(lz_hdr) < 4:
        raise zipfile.BadZipFile("Truncated ZIP LZMA header")
    _ver_hi, _ver_lo, props_size = struct.unpack("<BBH", lz_hdr)
    if props_size != 5 or info.compress_size < 4 + props_size:
        raise zipfile.BadZipFile("Invalid ZIP LZMA property header size")
    props = fh.read(props_size)
    if len(props) < 5:
        raise zipfile.BadZipFile("Truncated ZIP LZMA property bytes")
    dict_size = struct.unpack_from("<I", props, 1)[0]
    return props, dict_size


def _check_zip_lzma_dict_size(
    blob_path: Path | None,
    info: Any,
    *,
    max_dict_bytes: int = MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES,
    raw_fh: Any | None = None,
) -> str | None:
    """Validate ZIP_LZMA (method 14) property header dict_size <= ``max_dict_bytes``."""
    if raw_fh is not None:
        _, dict_size = _read_zip_lzma_header(raw_fh, info)
        if dict_size > max_dict_bytes:
            return "rejected_decompression_memory_limit"
        return None
    if blob_path is None:
        return None
    with open(blob_path, "rb") as fh:
        _, dict_size = _read_zip_lzma_header(fh, info)
        if dict_size > max_dict_bytes:
            return "rejected_decompression_memory_limit"
    return None


class _BoundedZipMemberStream:
    """Chunk-bounded ZIP_BZIP2/ZIP_LZMA reader enforcing max_length per decompress step (R10.2).

    Stdlib ``zipfile.ZipExtFile._read1`` invokes ``bz2.BZ2Decompressor.decompress(data)`` and
    ``zipfile.LZMADecompressor.decompress(data)`` without ``max_length``, enabling huge single-call
    heap allocations from small compressed payloads. This stream decodes at most ``_STREAM_CHUNK_BYTES``
    per step, enforces ZIP_LZMA dictionary size, and validates CRC-32 and byte length at EOF.
    """

    def __init__(
        self,
        blob_path: Path,
        info: zipfile.ZipInfo,
        *,
        deadline: float | None = None,
        max_dict_bytes: int = MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES,
    ) -> None:
        self._fh = open(blob_path, "rb")
        self._info = info
        self._deadline = deadline
        self._crc = 0
        self._bytes_out = 0
        self._verified_eof = False
        try:
            if info.header_offset < 0:
                raise zipfile.BadZipFile("Invalid ZIP local header offset")
            if info.compress_type == zipfile.ZIP_LZMA:
                props, dict_size = _read_zip_lzma_header(self._fh, info)
                if dict_size > max_dict_bytes:
                    raise _ArchiveStreamLimitError("rejected_decompression_memory_limit")
                flt = lzma._decode_filter_properties(lzma.FILTER_LZMA1, props[:5])
                self._decomp: Any = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[flt])
                self._comp_remaining = max(0, info.compress_size - 4 - len(props))
            elif info.compress_type in (zipfile.ZIP_BZIP2, zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
                self._fh.seek(info.header_offset)
                lh = self._fh.read(30)
                if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
                    raise zipfile.BadZipFile("Invalid ZIP local file header")
                fname_len, extra_len = struct.unpack_from("<HH", lh, 26)
                self._fh.seek(info.header_offset + 30 + fname_len + extra_len)
                if info.compress_type == zipfile.ZIP_BZIP2:
                    self._decomp = bz2.BZ2Decompressor()
                elif info.compress_type == zipfile.ZIP_DEFLATED:
                    self._decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                else:
                    self._decomp = None
                self._comp_remaining = max(0, info.compress_size)
            else:
                raise zipfile.BadZipFile("Unsupported ZIP member method for bounded stream")
        except Exception:
            self._fh.close()
            raise

    def __enter__(self) -> _BoundedZipMemberStream:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def close(self) -> None:
        self._fh.close()

    def _verify_eof(self) -> None:
        if self._verified_eof:
            return
        self._verified_eof = True
        if self._comp_remaining or getattr(self._decomp, "unused_data", b""):
            raise zipfile.BadZipFile("ZIP member compressed size mismatch")
        if self._info.compress_type in (zipfile.ZIP_BZIP2, zipfile.ZIP_DEFLATED) and not self._decomp.eof:
            raise zipfile.BadZipFile("Truncated ZIP compressed stream")
        if self._info.compress_type == zipfile.ZIP_STORED and self._comp_remaining > 0:
            raise zipfile.BadZipFile("Truncated ZIP stored stream")
        if (
            self._info.compress_type == zipfile.ZIP_LZMA
            and (self._info.flag_bits & 0x2)
            and not self._decomp.eof
        ):
            raise zipfile.BadZipFile("Truncated ZIP_LZMA stream")
        if self._bytes_out != self._info.file_size or (self._crc & 0xFFFFFFFF) != self._info.CRC:
            raise zipfile.BadZipFile("Bad CRC-32 or size mismatch in ZIP member")

    def read(self, size: int = -1) -> bytes:
        want = _STREAM_CHUNK_BYTES if (size is None or size < 0) else size
        if want == 0:
            return b""
        out = bytearray()
        while len(out) < want:
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            if self._decomp is None:
                if self._comp_remaining <= 0:
                    self._verify_eof()
                    break
                step = min(_STREAM_CHUNK_BYTES, want - len(out), self._comp_remaining)
                chunk = self._fh.read(step)
                if not chunk:
                    raise zipfile.BadZipFile("Truncated ZIP member payload")
                self._comp_remaining -= len(chunk)
                self._crc = zlib.crc32(chunk, self._crc)
                self._bytes_out += len(chunk)
                out.extend(chunk)
                if size is None or size < 0:
                    want = len(out) + _STREAM_CHUNK_BYTES
                continue
            if self._decomp.eof:
                self._verify_eof()
                break
            step = min(_STREAM_CHUNK_BYTES, want - len(out))
            unconsumed = getattr(self._decomp, "unconsumed_tail", b"")
            needs_in = getattr(self._decomp, "needs_input", not unconsumed)
            if not needs_in or unconsumed:
                chunk = self._decomp.decompress(unconsumed, max_length=step)
            else:
                if self._comp_remaining <= 0:
                    self._verify_eof()
                    break
                raw_chunk = self._fh.read(min(_STREAM_CHUNK_BYTES, self._comp_remaining))
                if not raw_chunk:
                    raise zipfile.BadZipFile("Truncated ZIP member payload")
                self._comp_remaining -= len(raw_chunk)
                chunk = self._decomp.decompress(raw_chunk, max_length=step)
            if chunk:
                self._crc = zlib.crc32(chunk, self._crc)
                self._bytes_out += len(chunk)
                out.extend(chunk)
            elif self._decomp.eof:
                self._verify_eof()
                break
            if size is None or size < 0:
                want = len(out) + _STREAM_CHUNK_BYTES
        return bytes(out)


class _BoundedDecompressReader:
    """File-like wrapper accounting for EVERY decompressed byte (including tarfile header/skip reads)."""

    def __init__(
        self,
        inner: Any,
        *,
        archive_disk_bytes: int,
        is_compressed: bool,
        max_total_bytes: int,
        deadline: float,
    ) -> None:
        self._inner = inner
        self._archive_disk_bytes = max(1, archive_disk_bytes)
        self._is_compressed = is_compressed
        self._max_total_bytes = max_total_bytes
        self._deadline = deadline
        self.total_decompressed_bytes = 0

    def read(self, size: int = -1) -> bytes:
        want = _STREAM_CHUNK_BYTES if (size is None or size < 0) else size
        if want == 0:
            return b""
        out = bytearray()
        while len(out) < want:
            if time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            step = min(_STREAM_CHUNK_BYTES, want - len(out))
            chunk = self._inner.read(step)
            if not chunk:
                break
            self.total_decompressed_bytes += len(chunk)
            if self.total_decompressed_bytes > self._max_total_bytes:
                raise _ArchiveStreamLimitError("rejected_total_size_limit")
            if (
                self._is_compressed
                and self.total_decompressed_bytes > _RATIO_ENFORCE_THRESHOLD_BYTES
                and _ratio_exceeded(self.total_decompressed_bytes, self._archive_disk_bytes)
            ):
                raise _ArchiveStreamLimitError("rejected_decompression_bomb_ratio")
            out.extend(chunk)
            if size is None or size < 0:
                # Only continue draining when caller explicitly requested EOF (-1)
                want = self._max_total_bytes + _STREAM_CHUNK_BYTES
        return bytes(out)


class _DeadlineRawReadFile:
    """Raw file-like wrapper enforcing cooperative monotonic deadlines across every raw chunk read."""

    def __init__(self, inner: Any, *, deadline: float | None) -> None:
        self._inner = inner
        self._deadline = deadline

    def read(self, size: int = -1) -> bytes:
        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise _ArchiveStreamLimitError("aborted_cooperative_budget")
        if size is None or size < 0:
            return self._inner.read(_STREAM_CHUNK_BYTES)
        if size == 0:
            return b""
        if size <= _STREAM_CHUNK_BYTES:
            return self._inner.read(size)
        out = bytearray()
        while len(out) < size:
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            step = min(_STREAM_CHUNK_BYTES, size - len(out))
            chunk = self._inner.read(step)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    def readinto(self, b: Any) -> int:
        chunk = self.read(len(b))
        n = len(chunk)
        b[:n] = chunk
        return n

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._inner.seek(offset, whence)

    def tell(self) -> int:
        return self._inner.tell()

    def seekable(self) -> bool:
        return bool(getattr(self._inner, "seekable", lambda: False)())

    def flush(self) -> None:
        return None


class _BoundedMultiStreamReader:
    """Bounded multi-stream reader for ``lzma.FORMAT_XZ`` and ``bz2`` with deadline and empty-stream caps."""

    def __init__(
        self,
        raw_fh: Any,
        *,
        allow_nul_stream_padding: bool,
        new_decompressor: Any,
        deadline: float | None = None,
        max_streams: int = MAX_CONCAT_STREAMS,
        max_empty_streams: int = MAX_CONSECUTIVE_EMPTY_STREAMS,
        eof_error_cls: type[Exception] = EOFError,
        padding_error_cls: type[Exception] = lzma.LZMAError,
    ) -> None:
        self._raw_fh = raw_fh
        self._allow_nul_stream_padding = allow_nul_stream_padding
        self._new_decompressor = new_decompressor
        self._deadline = deadline
        self._max_streams = max(1, max_streams)
        self._max_empty_streams = max(1, max_empty_streams)
        self._eof_error_cls = eof_error_cls
        self._padding_error_cls = padding_error_cls
        self._decomp = self._new_decompressor()
        self._buf = bytearray()
        self._pending_raw = bytearray()
        self._saw_any_input = False
        self._eof = False
        self._stream_count = 1
        self._consecutive_empty_streams = 0
        self._current_stream_emitted = False

    def read(self, size: int = -1) -> bytes:
        want = _STREAM_CHUNK_BYTES if (size is None or size < 0) else size
        if want == 0:
            return b""
        while len(self._buf) < want and not self._eof:
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            if self._decomp.eof:
                if not self._pending_raw:
                    more = self._raw_fh.read(_STREAM_CHUNK_BYTES)
                    if not more:
                        self._eof = True
                        break
                    self._pending_raw.extend(more)
                if self._allow_nul_stream_padding and self._pending_raw[0] == 0:
                    # Strip valid 4-byte XZ stream padding blocks in O(N) C time (XZ format §2.2).
                    leading_nuls = len(self._pending_raw) - len(self._pending_raw.lstrip(b"\x00"))
                    pad_drop = leading_nuls & ~3
                    if pad_drop:
                        del self._pending_raw[:pad_drop]
                    if not self._pending_raw:
                        continue
                    if self._pending_raw[0] == 0:
                        if len(self._pending_raw) < 4:
                            more = self._raw_fh.read(_STREAM_CHUNK_BYTES)
                            if more:
                                self._pending_raw.extend(more)
                                continue
                        raise self._padding_error_cls("Invalid XZ stream padding length")
                self._stream_count += 1
                if self._stream_count > self._max_streams:
                    raise _ArchiveStreamLimitError("rejected_excessive_concat_streams")
                self._current_stream_emitted = False
                self._decomp = self._new_decompressor()

            if self._decomp.needs_input:
                if self._pending_raw:
                    raw_chunk = bytes(self._pending_raw[:_STREAM_CHUNK_BYTES])
                    del self._pending_raw[:_STREAM_CHUNK_BYTES]
                else:
                    raw_chunk = self._raw_fh.read(_STREAM_CHUNK_BYTES)
                    if not raw_chunk:
                        if self._saw_any_input:
                            raise self._eof_error_cls(
                                "Compressed file ended before the end-of-stream marker was reached"
                            )
                        self._eof = True
                        break
                self._saw_any_input = True
            else:
                raw_chunk = b""

            out = self._decomp.decompress(raw_chunk, max_length=max(1, want - len(self._buf)))
            if out:
                self._current_stream_emitted = True
                self._buf.extend(out)
            if self._decomp.eof:
                if not self._current_stream_emitted:
                    self._consecutive_empty_streams += 1
                    if self._consecutive_empty_streams > self._max_empty_streams:
                        raise _ArchiveStreamLimitError("rejected_excessive_empty_streams")
                else:
                    self._consecutive_empty_streams = 0
                trailing = self._decomp.unused_data
                if trailing:
                    self._pending_raw = bytearray(trailing) + self._pending_raw

        take = bytes(self._buf[:want])
        del self._buf[:want]
        return take

    def close(self) -> None:
        self._buf.clear()
        self._pending_raw.clear()


class _BoundedXzReader(_BoundedMultiStreamReader):
    """Memory- and deadline-capped strict XZ stream reader enforcing ``lzma.FORMAT_XZ`` and ``memlimit``."""

    def __init__(
        self,
        raw_fh: Any,
        *,
        memlimit: int = MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES,
        deadline: float | None = None,
        max_streams: int = MAX_CONCAT_STREAMS,
        max_empty_streams: int = MAX_CONSECUTIVE_EMPTY_STREAMS,
    ) -> None:
        self._memlimit = memlimit
        super().__init__(
            raw_fh,
            allow_nul_stream_padding=True,
            new_decompressor=lambda: lzma.LZMADecompressor(
                format=lzma.FORMAT_XZ, memlimit=self._memlimit
            ),
            deadline=deadline,
            max_streams=max_streams,
            max_empty_streams=max_empty_streams,
        )


class _BoundedBz2Reader(_BoundedMultiStreamReader):
    """Deadline- and empty-stream-capped BZ2 multi-member stream reader (POST-R8-AUDIT-05)."""

    def __init__(
        self,
        raw_fh: Any,
        *,
        deadline: float | None = None,
        max_streams: int = MAX_CONCAT_STREAMS,
        max_empty_streams: int = MAX_CONSECUTIVE_EMPTY_STREAMS,
    ) -> None:
        super().__init__(
            raw_fh,
            allow_nul_stream_padding=False,
            new_decompressor=bz2.BZ2Decompressor,
            deadline=deadline,
            max_streams=max_streams,
            max_empty_streams=max_empty_streams,
        )


class _BoundedGzipReader:
    """Deadline- and empty-member-capped streaming GZIP reader enforcing multi-member bounds (POST-R8-AUDIT-05)."""

    def __init__(
        self,
        raw_fh: Any,
        *,
        deadline: float | None = None,
        max_streams: int = MAX_CONCAT_STREAMS,
        max_empty_streams: int = MAX_CONSECUTIVE_EMPTY_STREAMS,
    ) -> None:
        self._raw_fh = raw_fh
        self._deadline = deadline
        self._max_streams = max(1, max_streams)
        self._max_empty_streams = max(1, max_empty_streams)
        self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._buf = bytearray()
        self._pending_raw = bytearray()
        self._unconsumed_tail = b""
        self._saw_any_input = False
        self._saw_trailing_nuls = False
        self._eof = False
        self._stream_count = 1
        self._consecutive_empty_streams = 0
        self._current_stream_emitted = False

    def read(self, size: int = -1) -> bytes:
        want = _STREAM_CHUNK_BYTES if (size is None or size < 0) else size
        if want == 0:
            return b""
        while len(self._buf) < want and not self._eof:
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            if self._decomp.eof:
                if not self._pending_raw:
                    more = self._raw_fh.read(_STREAM_CHUNK_BYTES)
                    if not more:
                        self._eof = True
                        break
                    self._pending_raw.extend(more)
                if self._pending_raw[0] == 0:
                    # RFC 1952 / gzip.GzipFile permits trailing zero-fill only at EOF.
                    del self._pending_raw[: len(self._pending_raw) - len(self._pending_raw.lstrip(b"\x00"))]
                    self._saw_trailing_nuls = True
                    if not self._pending_raw:
                        continue
                if self._saw_trailing_nuls:
                    raise OSError("Not a gzipped file")
                self._stream_count += 1
                if self._stream_count > self._max_streams:
                    raise _ArchiveStreamLimitError("rejected_excessive_concat_streams")
                self._current_stream_emitted = False
                self._unconsumed_tail = b""
                self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)

            if self._unconsumed_tail:
                raw_chunk = self._unconsumed_tail
                self._unconsumed_tail = b""
            elif self._pending_raw:
                raw_chunk = bytes(self._pending_raw[:_STREAM_CHUNK_BYTES])
                del self._pending_raw[:_STREAM_CHUNK_BYTES]
            else:
                raw_chunk = self._raw_fh.read(_STREAM_CHUNK_BYTES)
                if not raw_chunk:
                    if self._saw_any_input:
                        raise EOFError("Compressed file ended before the end-of-stream marker was reached")
                    self._eof = True
                    break
                self._saw_any_input = True

            out = self._decomp.decompress(raw_chunk, max_length=max(1, want - len(self._buf)))
            if out:
                self._current_stream_emitted = True
                self._buf.extend(out)
            # Check eof BEFORE unconsumed_tail: zlib sets unconsumed_tail == unused_data on stream end.
            if self._decomp.eof:
                if not self._current_stream_emitted:
                    self._consecutive_empty_streams += 1
                    if self._consecutive_empty_streams > self._max_empty_streams:
                        raise _ArchiveStreamLimitError("rejected_excessive_empty_streams")
                else:
                    self._consecutive_empty_streams = 0
                trailing = self._decomp.unused_data
                self._unconsumed_tail = b""
                if trailing:
                    self._pending_raw = bytearray(trailing) + self._pending_raw
            else:
                self._unconsumed_tail = self._decomp.unconsumed_tail

        take = bytes(self._buf[:want])
        del self._buf[:want]
        return take

    def close(self) -> None:
        self._buf.clear()
        self._pending_raw.clear()
        self._unconsumed_tail = b""


class _LegacyZstdReader:
    """Fallback for python-zstandard without a bounded-output decompressobj on Python 3.12/13."""

    def __init__(
        self,
        raw_fh: Any,
        *,
        max_window_bytes: int = MAX_ZSTD_DECOMPRESS_WINDOW_BYTES,
        deadline: float | None = None,
        max_streams: int = MAX_CONCAT_STREAMS,
        max_empty_streams: int = MAX_CONSECUTIVE_EMPTY_STREAMS,
    ) -> None:
        self._raw_fh = raw_fh
        self._max_window_bytes = max_window_bytes
        self._deadline = deadline
        self._max_streams = max_streams
        self._max_empty_streams = max_empty_streams
        self._dctx = _zstd.ZstdDecompressor(max_window_size=max_window_bytes)  # type: ignore[union-attr]
        self._decomp = self._dctx.decompressobj()
        self._buf = bytearray()
        self._pending_raw = bytearray()
        self._eof = False
        self._saw_any_input = False
        self._stream_count = 1
        self._consecutive_empty_streams = 0
        self._current_stream_emitted = False

    def read(self, size: int = -1) -> bytes:
        if self._eof and not self._buf:
            return b""
        want = _STREAM_CHUNK_BYTES if (size is None or size < 0) else size
        if want == 0:
            return b""

        while len(self._buf) < want and not self._eof:
            if self._deadline is not None and time.monotonic() >= self._deadline:
                raise _ArchiveStreamLimitError("aborted_cooperative_budget")
            if self._decomp.eof:
                if not self._pending_raw:
                    more = self._raw_fh.read(8)
                    if not more:
                        self._eof = True
                        break
                    self._pending_raw.extend(more)
                self._stream_count += 1
                if self._stream_count > self._max_streams:
                    raise _ArchiveStreamLimitError("rejected_excessive_concat_streams")
                self._current_stream_emitted = False
                self._decomp = self._dctx.decompressobj()

            if self._pending_raw:
                raw_chunk = bytes(self._pending_raw[:8])
                del self._pending_raw[:8]
            else:
                # Zstd blocks emit up to 128 KiB each. At least 3 bytes per block
                # header, so this cannot feed a long run of blocks in a single call.
                raw_chunk = self._raw_fh.read(8)
                if not raw_chunk:
                    if self._saw_any_input:
                        raise _zstd.ZstdError("Truncated Zstandard stream")  # type: ignore[union-attr]
                    self._eof = True
                    break
            self._saw_any_input = True

            out = self._decomp.decompress(raw_chunk)
            if out:
                self._current_stream_emitted = True
                self._buf.extend(out)
            if self._decomp.eof:
                if not self._current_stream_emitted:
                    self._consecutive_empty_streams += 1
                    if self._consecutive_empty_streams > self._max_empty_streams:
                        raise _ArchiveStreamLimitError("rejected_excessive_empty_streams")
                else:
                    self._consecutive_empty_streams = 0
                trailing = self._decomp.unused_data
                if trailing:
                    self._pending_raw = bytearray(trailing) + self._pending_raw

        take = bytes(self._buf[:want])
        del self._buf[:want]
        return take

    def close(self) -> None:
        self._buf.clear()
        self._pending_raw.clear()


def _zstd_reader(raw_fh: Any, deadline: float | None) -> Any:
    if _stdlib_zstd is None:
        return _LegacyZstdReader(raw_fh, deadline=deadline)
    return _BoundedMultiStreamReader(
        raw_fh,
        allow_nul_stream_padding=False,
        new_decompressor=lambda: _stdlib_zstd.ZstdDecompressor(
            options={_stdlib_zstd.DecompressionParameter.window_log_max:
                     MAX_ZSTD_DECOMPRESS_WINDOW_BYTES.bit_length() - 1}
        ),
        deadline=deadline,
    )


@contextmanager
def _open_bounded_tar_or_stream(
    blob_path: Path | bytes,
    fmt: str,
    *,
    archive_disk_bytes: int,
    max_total_bytes: int,
    deadline: float,
) -> Iterator[_BoundedDecompressReader]:
    """Open a raw or compressed stream wrapped in ``_BoundedDecompressReader``."""
    raw_fh = open(blob_path, "rb") if isinstance(blob_path, Path) else io.BytesIO(blob_path)
    inner: Any = None
    try:
        deadline_raw = _DeadlineRawReadFile(raw_fh, deadline=deadline)
        if fmt == "tar":
            inner = raw_fh
            is_comp = False
        elif fmt in ("tar.gz", "gz"):
            inner = _BoundedGzipReader(deadline_raw, deadline=deadline)
            is_comp = True
        elif fmt in ("tar.bz2", "bz2"):
            inner = _BoundedBz2Reader(deadline_raw, deadline=deadline)
            is_comp = True
        elif fmt in ("tar.xz", "xz"):
            inner = _BoundedXzReader(
                deadline_raw,
                memlimit=MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES,
                deadline=deadline,
            )
            is_comp = True
        elif fmt in ("tar.zst", "zst") and (_stdlib_zstd is not None or _zstd is not None):
            inner = _zstd_reader(deadline_raw, deadline)
            is_comp = True
        else:  # pragma: no cover
            raise UnsupportedArchiveFormatError(f"Unsupported archive stream format: {fmt}")

        yield _BoundedDecompressReader(
            inner,
            archive_disk_bytes=archive_disk_bytes,
            is_compressed=is_comp,
            max_total_bytes=max_total_bytes,
            deadline=deadline,
        )
    finally:
        if inner is not None and inner is not raw_fh:
            try:
                inner.close()
            except Exception:
                pass
        raw_fh.close()


def open_streaming_tar(guard: _BoundedDecompressReader, deadline: float) -> tarfile.TarFile:
    """Use stream-only parsing and identical name, metadata and deadline limits on every path."""
    options = {"stream": True} if sys.version_info >= (3, 13) else {}
    return tarfile.open(
        fileobj=guard, mode="r|", tarinfo=make_bounded_tarinfo_cls(deadline),
        errors="replace", **options,
    )


@dataclass(frozen=True)
class ScrubbedArchiveMember:
    archive_entry: str
    sanitized_filename: str
    scrubbed_bytes: bytes
    size_bytes: int
    sha256: str
    md5: str
    sha1: str
    detected_mime: str
    magic_description: str
    redacted_flag_spans: int
    is_nested_archive: bool


@dataclass(frozen=True)
class ArchiveExtractionOutcome:
    archive_format: str
    extracted: list[ScrubbedArchiveMember]
    skipped: list[dict[str, str]]
    total_extracted_bytes: int
    raw_flag_candidates: list[str]
    budget_exhausted: bool


def detect_archive_format(blob_path: Path | bytes, *, deadline: float | None = None) -> str:
    """Identify supported archive/compression format strictly from magic bytes."""
    with (open(blob_path, "rb") if isinstance(blob_path, Path) else io.BytesIO(blob_path)) as fh:
        head = fh.read(1024)

    if len(head) < 4:
        raise UnsupportedArchiveFormatError("File is too small to be a supported archive")
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        raise UnsupportedArchiveFormatError(
            "7z extraction is not enabled in the offline safe extractor (supported: zip, tar, gz, bz2, xz, zst)"
        )
    if head.startswith(b"Rar!\x1a\x07"):
        raise UnsupportedArchiveFormatError(
            "RAR extraction is not enabled in the offline safe extractor (supported: zip, tar, gz, bz2, xz, zst)"
        )
    if head.startswith(b"\x1f\x8b\x08"):
        return "tar.gz" if _probe_compressed_tar(blob_path, "gz", deadline) else "gz"
    if head.startswith(b"BZh"):
        return "tar.bz2" if _probe_compressed_tar(blob_path, "bz2", deadline) else "bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "tar.xz" if _probe_compressed_tar(blob_path, "xz", deadline) else "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        if _zstd is None and _stdlib_zstd is None:
            raise UnsupportedArchiveFormatError("zstandard library is unavailable in this environment")
        return "tar.zst" if _probe_compressed_tar(blob_path, "zst", deadline) else "zst"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    raise UnsupportedArchiveFormatError(
        "Unsupported archive magic signature (supported: zip, tar, gz, bz2, xz, zst)"
    )


_PROBE_MAX_RAW_BYTES = 262_144


class _BoundedRawReadFile:
    """Raw file-like wrapper capping bytes read during compressed TAR probing (POST-R6-AUDIT-10)."""

    def __init__(self, inner: Any, *, max_raw_bytes: int = _PROBE_MAX_RAW_BYTES) -> None:
        self._inner = inner
        self._remaining = max_raw_bytes

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            raise _ArchiveStreamLimitError("aborted_probe_budget")
        req = self._remaining if (size is None or size < 0) else min(size, self._remaining)
        chunk = self._inner.read(req)
        self._remaining -= len(chunk)
        return chunk


def _probe_compressed_tar(blob_path: Path | bytes, codec: str, deadline: float | None = None) -> bool:
    """Read only the first 512 decompressed bytes within bounded raw input to check for POSIX ustar."""
    try:
        with (open(blob_path, "rb") if isinstance(blob_path, Path) else io.BytesIO(blob_path)) as raw_fh:
            bounded_raw = _BoundedRawReadFile(raw_fh, max_raw_bytes=_PROBE_MAX_RAW_BYTES)
            if codec == "gz":
                sample = _BoundedGzipReader(bounded_raw, deadline=deadline).read(512)
            elif codec == "bz2":
                sample = _BoundedBz2Reader(bounded_raw, deadline=deadline).read(512)
            elif codec == "xz":
                sample = _BoundedXzReader(bounded_raw, memlimit=MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES, deadline=deadline).read(
                    512
                )
            elif codec == "zst":
                sample = _zstd_reader(bounded_raw, deadline).read(512)
            else:
                return False
        return len(sample) > 262 and sample[257:262] == b"ustar"
    except Exception:
        return False


def _is_nested_archive_magic(head: bytes) -> bool:
    return (
        head.startswith(b"PK\x03\x04")
        or (len(head) > 262 and head[257:262] == b"ustar")
        or head.startswith(b"\x1f\x8b\x08")
        or head.startswith(b"BZh")
        or head.startswith(b"\xfd7zXZ\x00")
        or head.startswith(b"\x28\xb5\x2f\xfd")
        or head.startswith(b"7z\xbc\xaf\x27\x1c")
        or head.startswith(b"Rar!\x1a\x07")
    )


def validate_archive_member_path(raw_name: str) -> str | None:
    """Return rejection reason if archive member path is unsafe, else None."""
    if not raw_name or "\x00" in raw_name:
        return "rejected_invalid_filename"
    if any(ord(ch) < 32 for ch in raw_name):
        return "rejected_control_char_filename"
    if raw_name.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(raw_name):
        return "rejected_path_traversal"

    normalized = raw_name.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if not parts or any(p in ("..", "") for p in parts):
        return "rejected_path_traversal"
    return None


def _read_bounded_member_stream(
    stream: Any,
    *,
    compressed_ref_bytes: int,
    archive_disk_bytes: int,
    prior_total_bytes: int,
    prior_compressed_bytes: int = 0,
    deadline: float,
) -> tuple[bytes | None, str | None, bool]:
    """Read decompressed chunks with strict per-entry, aggregate, true ratio, and monotonic time caps."""
    buf = bytearray()
    disk_denom = max(1, archive_disk_bytes)
    while True:
        if time.monotonic() >= deadline:
            return None, "aborted_cooperative_budget", True
        try:
            chunk = stream.read(_STREAM_CHUNK_BYTES)
        except _ArchiveStreamLimitError as lim_exc:
            return (
                None,
                lim_exc.reason,
                lim_exc.reason == "aborted_cooperative_budget",
            )
        if not chunk:
            break
        next_entry_len = len(buf) + len(chunk)
        next_total_len = prior_total_bytes + next_entry_len

        if next_entry_len > MAX_ENTRY_EXTRACT_BYTES:
            return None, "rejected_entry_size_limit", False
        if next_total_len > MAX_TOTAL_EXTRACT_BYTES:
            return None, "rejected_total_size_limit", False

        if next_entry_len > _RATIO_ENFORCE_THRESHOLD_BYTES:
            if (
                compressed_ref_bytes > 0
                and _ratio_exceeded(next_entry_len, compressed_ref_bytes)
            ):
                return None, "rejected_decompression_bomb_ratio", False
            if _ratio_exceeded(next_total_len, disk_denom):
                return None, "rejected_decompression_bomb_ratio", False
        # P6B-AUDIT-04: enforce aggregate expansion ratio across ALL extracted members
        # (including sub-16 KiB members) once cumulative decompressed output exceeds 16 KiB.
        if _aggregate_ratio_exceeded(next_total_len, disk_denom):
            return None, "rejected_decompression_bomb_ratio", False
        if compressed_ref_bytes > 0 and _aggregate_ratio_exceeded(
            next_total_len, prior_compressed_bytes + compressed_ref_bytes
        ):
            return None, "rejected_decompression_bomb_ratio", False

        buf.extend(chunk)

    return bytes(buf), None, False


def inspect_forensics_archive(
    blob_path: Path,
    original_filename: str,
    *,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    budget_seconds: float = 1.5,
) -> tuple[dict[str, Any], list[str]]:
    """Inspect archive members non-destructively with strict decompressed-byte, ratio, and time caps."""
    deadline = time.monotonic() + max(0.05, budget_seconds)
    fmt = detect_archive_format(blob_path, deadline=deadline)
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )
    archive_size = max(1, blob_path.stat().st_size)
    raw_candidates: list[str] = []
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    total_headers = 0
    total_uncompressed = 0
    truncated = False
    budget_exhausted = False
    aggregate_ratio_exceeded = False
    stream_limit_reason: str | None = None

    seen_candidates: set[str] = set()

    def _note_name_flags(name: str) -> str:
        if len(raw_candidates) < 50:
            for cand in extract_flag_candidates(name, compiled_custom=resolved_custom):
                if cand not in seen_candidates:
                    seen_candidates.add(cand)
                    raw_candidates.append(cand)
                    if len(raw_candidates) == 50:
                        break
        return redact_forensics_text(name, compiled_custom=resolved_custom, max_output_chars=240)

    if fmt == "zip":
        safe_total_uncompressed = 0
        safe_total_compressed = 0
        has_unsupported_comp = False
        try:
            infos, total_headers, truncated, cd_budget_exhausted = _scan_zip_cd_bounded(
                blob_path, max_headers=MAX_SCAN_HEADERS, deadline=deadline
            )
            if cd_budget_exhausted:
                budget_exhausted = True
            with open(blob_path, "rb") as raw_zip_fh:
                for entry_idx, info in enumerate(infos[:MAX_SCAN_HEADERS]):
                    if time.monotonic() >= deadline:
                        budget_exhausted = True
                        truncated = True
                        break
                    raw_name = _normalize_utf8_text(info.filename)
                    path_issue = None if info.is_dir() else validate_archive_member_path(raw_name)
                    mode_bits = (info.external_attr >> 16) & 0xFFFF
                    is_symlink = stat.S_ISLNK(mode_bits)
                    is_special = (
                        stat.S_ISFIFO(mode_bits)
                        or stat.S_ISCHR(mode_bits)
                        or stat.S_ISBLK(mode_bits)
                        or stat.S_ISSOCK(mode_bits)
                    )
                    is_encrypted = bool(info.flag_bits & 0x41)
                    unsupported_comp = (
                        info.compress_type not in _ALLOWED_ZIP_COMPRESS_TYPES
                        or bool(info.flag_bits & 0x20)
                    )
                    lzma_mem_issue = False
                    if (
                        not info.is_dir()
                        and not is_encrypted
                        and not unsupported_comp
                        and info.compress_type == zipfile.ZIP_LZMA
                    ):
                        lzma_mem_issue = (
                            _check_zip_lzma_dict_size(blob_path, info, raw_fh=raw_zip_fh) is not None
                        )
                    if not info.is_dir() and (unsupported_comp or lzma_mem_issue):
                        has_unsupported_comp = True
                    high_ratio = (
                        _ratio_exceeded(info.file_size, info.compress_size)
                        if info.compress_size > 0
                        else (info.file_size > int(MAX_EXPANSION_RATIO))
                    )
                    is_bomb = (
                        (info.file_size > MAX_ENTRY_EXTRACT_BYTES)
                        or (
                            info.file_size > _RATIO_ENFORCE_THRESHOLD_BYTES
                            and high_ratio
                        )
                        or lzma_mem_issue
                    )
                    total_uncompressed += max(0, info.file_size)
                    safe_display = _note_name_flags(raw_name)
                    extractable = (
                        not info.is_dir()
                        and path_issue is None
                        and not is_symlink
                        and not is_special
                        and not is_encrypted
                        and not unsupported_comp
                        and not is_bomb
                        and info.file_size > 0
                    )
                    if extractable:
                        safe_total_uncompressed += info.file_size
                        safe_total_compressed += max(0, info.compress_size)
                    if len(entries) < MAX_INSPECT_ENTRIES:
                        entries.append(
                            {
                                "entry_index": entry_idx,
                                "name": safe_display,
                                "is_dir": info.is_dir(),
                                "size_bytes": info.file_size,
                                "compressed_bytes": info.compress_size,
                                "encrypted": is_encrypted,
                                "is_symlink": is_symlink,
                                "is_special": is_special,
                                "is_traversal": path_issue is not None,
                                "bomb_indicator": is_bomb,
                                "extractable": extractable,
                            }
                        )
        except (
            zipfile.BadZipFile,
            zlib.error,
            EOFError,
            lzma.LZMAError,
            NotImplementedError,
            RuntimeError,
            struct.error,
            OSError,
            UnicodeDecodeError,
            OverflowError,
            *_ZSTD_ERRORS,
        ) as exc:
            raise ValueError("Malformed or corrupted ZIP archive") from exc
        if has_unsupported_comp:
            warnings.append(
                "Archive contains entry with unsupported or memory-unbounded compression method blocked from extraction."
            )
        if _aggregate_ratio_exceeded(safe_total_uncompressed, archive_size) or (
            safe_total_compressed > 0
            and _aggregate_ratio_exceeded(safe_total_uncompressed, safe_total_compressed)
        ):
            aggregate_ratio_exceeded = True
            for e in entries:
                if not e["is_dir"] and e["size_bytes"] > 0:
                    comp = max(1, int(e["compressed_bytes"] or 0))
                    if _ratio_exceeded(int(e["size_bytes"]), comp):
                        e["bomb_indicator"] = True
                        e["extractable"] = False

    elif fmt.startswith("tar"):
        is_comp_tar = fmt != "tar"
        try:
            with _open_bounded_tar_or_stream(
                blob_path,
                fmt,
                archive_disk_bytes=archive_size,
                max_total_bytes=MAX_TOTAL_EXTRACT_BYTES,
                deadline=deadline,
            ) as guard:
                with open_streaming_tar(guard, deadline) as tf:
                    while True:
                        if time.monotonic() >= deadline:
                            budget_exhausted = True
                            truncated = True
                            break
                        member = tf.next()
                        if member is None:
                            break
                        total_headers += 1
                        if total_headers > MAX_SCAN_HEADERS:
                            truncated = True
                            break
                        raw_name = _normalize_utf8_text(member.name)
                        path_issue = None if member.isdir() else validate_archive_member_path(raw_name)
                        is_symlink = member.issym()
                        is_hardlink = member.islnk()
                        is_special = member.isdev() or member.isfifo()
                        tar_high_ratio = (
                            is_comp_tar
                            and member.size > _RATIO_ENFORCE_THRESHOLD_BYTES
                            and _ratio_exceeded(member.size, archive_size)
                        )
                        is_bomb = (member.size > MAX_ENTRY_EXTRACT_BYTES) or tar_high_ratio
                        total_uncompressed += max(0, member.size)
                        safe_display = _note_name_flags(raw_name)
                        extractable = (
                            member.isfile()
                            and path_issue is None
                            and not is_symlink
                            and not is_hardlink
                            and not is_special
                            and not is_bomb
                            and member.size > 0
                        )
                        if len(entries) < MAX_INSPECT_ENTRIES:
                            entries.append(
                                {
                                    "entry_index": total_headers - 1,
                                    "name": safe_display,
                                    "is_dir": member.isdir(),
                                    "size_bytes": max(0, member.size),
                                    "compressed_bytes": None,
                                    "encrypted": False,
                                    "is_symlink": is_symlink or is_hardlink,
                                    "is_special": is_special,
                                    "is_traversal": path_issue is not None,
                                    "bomb_indicator": is_bomb,
                                    "extractable": extractable,
                                }
                            )
                        # In streaming TAR, advancing past a bomb entry requires decompressing it; halt fail-closed
                        if is_comp_tar and (
                            is_bomb or total_uncompressed > MAX_TOTAL_EXTRACT_BYTES
                        ):
                            stream_limit_reason = (
                                "rejected_decompression_bomb_ratio"
                                if tar_high_ratio
                                else "rejected_entry_size_limit"
                            )
                            truncated = True
                            break
        except _ArchiveStreamLimitError as lim_exc:
            stream_limit_reason = lim_exc.reason
            truncated = True
            if lim_exc.reason == "aborted_cooperative_budget":
                budget_exhausted = True
        except (
            tarfile.TarError,
            EOFError,
            OSError,
            lzma.LZMAError,
            zlib.error,
            *_ZSTD_ERRORS,
            IndexError,
            RecursionError,
            ValueError,
            UnicodeDecodeError,
            OverflowError,
        ) as exc:
            raise ValueError("Malformed or corrupted TAR archive") from exc

    else:
        stem = Path(original_filename).stem or "decompressed.bin"
        safe_display = _note_name_flags(stem)
        total_headers = 1
        entries.append(
            {
                "entry_index": 0,
                "name": safe_display,
                "is_dir": False,
                "size_bytes": None,
                "compressed_bytes": archive_size,
                "encrypted": False,
                "is_symlink": False,
                "is_special": False,
                "is_traversal": False,
                "bomb_indicator": False,
                "extractable": True,
            }
        )

    if any(e["is_traversal"] for e in entries):
        warnings.append("Path traversal ('zip-slip') entry detected and blocked from extraction.")
    if any(e["is_symlink"] for e in entries):
        warnings.append("Symbolic or hard link entry detected and blocked from extraction.")
    if any(e["is_special"] for e in entries):
        warnings.append("Special device/FIFO entry detected and blocked from extraction.")
    if (
        any(e["bomb_indicator"] for e in entries)
        or aggregate_ratio_exceeded
        or total_uncompressed > MAX_TOTAL_EXTRACT_BYTES
        or stream_limit_reason in ("rejected_decompression_bomb_ratio", "rejected_total_size_limit", "rejected_entry_size_limit")
    ):
        warnings.append(
            "Archive exceeds safe per-entry (16 MiB), aggregate (64 MiB), or 100:1 decompression ratio thresholds."
        )
    if stream_limit_reason is not None:
        warnings.append(
            f"Stream inspection halted fail-closed ({stream_limit_reason}) to prevent unbounded decompression."
        )

    return (
        {
            "mode": "inspect",
            "archive_format": fmt,
            "archive_size_bytes": archive_size,
            "total_entries": total_headers,
            "returned_entries": len(entries),
            "truncated": truncated or total_headers > len(entries),
            "budget_exhausted": budget_exhausted,
            "declared_uncompressed_bytes": total_uncompressed,
            "limits": {
                "max_depth": MAX_ARCHIVE_DEPTH,
                "max_extract_files": MAX_EXTRACT_ENTRIES,
                "max_entry_bytes": MAX_ENTRY_EXTRACT_BYTES,
                "max_total_bytes": MAX_TOTAL_EXTRACT_BYTES,
                "max_ratio": MAX_EXPANSION_RATIO,
            },
            "warnings": warnings,
            "entries": entries,
            "limitations": (
                "Bounded streaming header inspection (max 500 displayed entries, 1.5s budget). Controlled extraction "
                "enforces depth=1, <=32 files, <=16 MiB/entry, <=64 MiB aggregate, and <=100:1 true stream ratio."
            ),
        },
        raw_candidates,
    )


def extract_forensics_archive(
    blob_path: Path,
    original_filename: str,
    *,
    selected_entries: list[str] | None = None,
    selected_entry_indices: list[int] | None = None,
    max_files: int = 16,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    budget_seconds: float = 2.0,
) -> ArchiveExtractionOutcome:
    """Stream-extract safe archive entries in memory (<=16 MiB/entry, <=64 MiB total, depth=1) and scrub flag spans."""
    deadline = time.monotonic() + max(0.05, budget_seconds)
    fmt = detect_archive_format(blob_path, deadline=deadline)
    capped_max = max(1, min(max_files, MAX_EXTRACT_ENTRIES))
    selected_set = set(selected_entries) if selected_entries is not None else None
    selected_indices_set = (
        set(selected_entry_indices) if selected_entry_indices is not None else None
    )

    def _is_entry_selected(entry_idx: int, raw_name: str, safe_label: str) -> bool:
        if selected_indices_set is None and selected_set is None:
            return True
        if selected_indices_set is not None and entry_idx in selected_indices_set:
            return True
        if selected_set is not None and (raw_name in selected_set or safe_label in selected_set):
            return True
        return False
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )

    archive_disk_bytes = max(1, blob_path.stat().st_size)
    extracted: list[ScrubbedArchiveMember] = []
    skipped: list[dict[str, str]] = []
    total_extracted_bytes = 0
    raw_candidates: list[str] = []
    cand_seen: set[str] = set()
    budget_exhausted = False

    def _record_cands(vals: list[str]) -> None:
        for v in vals:
            if v not in cand_seen and len(raw_candidates) < 50:
                cand_seen.add(v)
                raw_candidates.append(v)

    def _append_skipped(entry_label: str, reason: str) -> bool:
        """Append to ``skipped`` strictly within ``MAX_SKIPPED_ENTRIES`` across all skip categories."""
        if len(skipped) < MAX_SKIPPED_ENTRIES:
            skipped.append({"archive_entry": entry_label, "reason": reason})
            return True
        return False

    def _finalize_member(raw_entry_name: str, raw_bytes: bytes) -> None:
        nonlocal total_extracted_bytes, budget_exhausted
        _record_cands(extract_flag_candidates(raw_entry_name, compiled_custom=resolved_custom))
        red_res = redact_flags_in_bytes(raw_bytes, compiled_custom=resolved_custom, deadline=deadline)
        if time.monotonic() >= deadline:
            budget_exhausted = True
        _record_cands(red_res.flag_candidates)
        scrubbed = red_res.redacted_bytes
        safe_name = sanitize_forensics_filename(
            raw_entry_name,
            compiled_custom=resolved_custom,
            flatten_relpath=True,
        )
        safe_entry_label = redact_forensics_text(
            raw_entry_name, compiled_custom=resolved_custom, max_output_chars=240
        )
        mime, desc = detect_magic(scrubbed[:8192], custom_regex=flag_regex)
        total_extracted_bytes += len(scrubbed)
        extracted.append(
            ScrubbedArchiveMember(
                archive_entry=safe_entry_label,
                sanitized_filename=safe_name,
                scrubbed_bytes=scrubbed,
                size_bytes=len(scrubbed),
                sha256=hashlib.sha256(scrubbed).hexdigest(),
                md5=hashlib.md5(scrubbed).hexdigest(),
                sha1=hashlib.sha1(scrubbed).hexdigest(),
                detected_mime=mime,
                magic_description=desc,
                redacted_flag_spans=red_res.redacted_spans_count,
                is_nested_archive=_is_nested_archive_magic(scrubbed[:512]),
            )
        )

    if fmt == "zip":
        cumulative_compressed_bytes = 0
        try:
            _cd_entries, _cd_total, cd_trunc, cd_budget = _scan_zip_cd_bounded(
                blob_path, max_headers=MAX_SCAN_HEADERS, deadline=deadline
            )
            if cd_budget:
                budget_exhausted = True
                _append_skipped("archive", "aborted_cooperative_budget")
            elif cd_trunc:
                _append_skipped("archive", "skipped_max_headers_limit")
            if not cd_budget and not cd_trunc:
                for entry_idx, info in enumerate(_cd_entries[:MAX_SCAN_HEADERS]):
                    if time.monotonic() >= deadline:
                        budget_exhausted = True
                        break
                    raw_name = _normalize_utf8_text(info.filename)
                    safe_label = redact_forensics_text(
                        raw_name, compiled_custom=resolved_custom, max_output_chars=240
                    )
                    if not _is_entry_selected(entry_idx, raw_name, safe_label):
                        continue
                    if info.is_dir():
                        continue
                    if len(extracted) >= capped_max:
                        if not _append_skipped(safe_label, "skipped_max_files_limit"):
                            break
                        continue

                    mode_bits = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_ISLNK(mode_bits):
                        _append_skipped(safe_label, "rejected_symlink")
                        continue
                    if (
                        stat.S_ISFIFO(mode_bits)
                        or stat.S_ISCHR(mode_bits)
                        or stat.S_ISBLK(mode_bits)
                        or stat.S_ISSOCK(mode_bits)
                    ):
                        _append_skipped(safe_label, "rejected_special_file")
                        continue
                    path_err = validate_archive_member_path(raw_name)
                    if path_err is not None:
                        _append_skipped(safe_label, path_err)
                        continue
                    if info.flag_bits & 0x41:
                        _append_skipped(safe_label, "rejected_encrypted_entry")
                        continue
                    if (
                        info.compress_type not in _ALLOWED_ZIP_COMPRESS_TYPES
                        or bool(info.flag_bits & 0x20)
                    ):
                        _append_skipped(safe_label, "rejected_unsupported_compression")
                        continue
                    if info.file_size > MAX_ENTRY_EXTRACT_BYTES:
                        _append_skipped(safe_label, "rejected_entry_size_limit")
                        continue
                    if (total_extracted_bytes + max(0, info.file_size)) > MAX_TOTAL_EXTRACT_BYTES:
                        _append_skipped(safe_label, "rejected_total_size_limit")
                        break
                    if info.file_size > _RATIO_ENFORCE_THRESHOLD_BYTES and (
                        (
                            info.compress_size > 0
                            and _ratio_exceeded(info.file_size, info.compress_size)
                        )
                        or (info.compress_size == 0)
                        or _ratio_exceeded(info.file_size, archive_disk_bytes)
                    ):
                        _append_skipped(safe_label, "rejected_decompression_bomb_ratio")
                        continue

                    try:
                        with _BoundedZipMemberStream(
                            blob_path, info, deadline=deadline
                        ) as zstream:
                            raw_data, err_reason, timed_out = _read_bounded_member_stream(
                                zstream,
                                compressed_ref_bytes=info.compress_size,
                                archive_disk_bytes=archive_disk_bytes,
                                prior_total_bytes=total_extracted_bytes,
                                prior_compressed_bytes=cumulative_compressed_bytes,
                                deadline=deadline,
                            )
                    except _ArchiveStreamLimitError as lim_exc:
                        raw_data = None
                        err_reason = lim_exc.reason
                        timed_out = lim_exc.reason == "aborted_cooperative_budget"
                    if timed_out:
                        budget_exhausted = True
                        _append_skipped(safe_label, "aborted_cooperative_budget")
                        break
                    if err_reason is not None or raw_data is None:
                        _append_skipped(safe_label, err_reason or "rejected_unreadable")
                        if err_reason == "rejected_total_size_limit" or (
                            err_reason == "rejected_decompression_bomb_ratio"
                            and len(skipped) >= MAX_SKIPPED_ENTRIES
                        ):
                            break
                        continue
                    if len(raw_data) == 0:
                        _append_skipped(safe_label, "skipped_empty_file")
                        continue
                    cumulative_compressed_bytes += max(0, info.compress_size)
                    _finalize_member(raw_name, raw_data)
        except (
            zipfile.BadZipFile,
            zlib.error,
            EOFError,
            lzma.LZMAError,
            NotImplementedError,
            RuntimeError,
            struct.error,
            OSError,
            UnicodeDecodeError,
            OverflowError,
            *_ZSTD_ERRORS,
        ) as exc:
            raise ValueError("Malformed or corrupted ZIP archive") from exc

    elif fmt.startswith("tar"):
        is_comp_tar = fmt != "tar"
        try:
            with _open_bounded_tar_or_stream(
                blob_path,
                fmt,
                archive_disk_bytes=archive_disk_bytes,
                max_total_bytes=MAX_TOTAL_EXTRACT_BYTES,
                deadline=deadline,
            ) as guard:
                with open_streaming_tar(guard, deadline) as tf:
                    scanned = 0
                    while scanned < MAX_SCAN_HEADERS:
                        if time.monotonic() >= deadline:
                            budget_exhausted = True
                            break
                        member = tf.next()
                        if member is None:
                            break
                        scanned += 1
                        raw_name = _normalize_utf8_text(member.name)
                        safe_label = redact_forensics_text(
                            raw_name, compiled_custom=resolved_custom, max_output_chars=240
                        )

                        # In a compressed streaming TAR, advancing past a bomb entry would decompress it:
                        # fail closed BEFORE calling the next tf.next() if declared size already exceeds bounds.
                        if is_comp_tar and member.size > _RATIO_ENFORCE_THRESHOLD_BYTES and (
                            _ratio_exceeded(member.size, archive_disk_bytes)
                        ):
                            _append_skipped(safe_label, "rejected_decompression_bomb_ratio")
                            break
                        if member.size > MAX_ENTRY_EXTRACT_BYTES:
                            _append_skipped(safe_label, "rejected_entry_size_limit")
                            if is_comp_tar:
                                break
                            continue
                        if (guard.total_decompressed_bytes + max(0, member.size)) > MAX_TOTAL_EXTRACT_BYTES:
                            _append_skipped(safe_label, "rejected_total_size_limit")
                            break

                        entry_idx = scanned - 1
                        if not _is_entry_selected(entry_idx, raw_name, safe_label):
                            continue
                        if member.isdir():
                            continue
                        if len(extracted) >= capped_max:
                            if not _append_skipped(safe_label, "skipped_max_files_limit"):
                                break
                            continue
                        if member.issym():
                            _append_skipped(safe_label, "rejected_symlink")
                            continue
                        if member.islnk():
                            _append_skipped(safe_label, "rejected_hardlink")
                            continue
                        if member.isdev() or member.isfifo() or not member.isfile():
                            _append_skipped(safe_label, "rejected_special_file")
                            continue
                        path_err = validate_archive_member_path(raw_name)
                        if path_err is not None:
                            _append_skipped(safe_label, path_err)
                            continue

                        m_stream = tf.extractfile(member)
                        if m_stream is None:
                            _append_skipped(safe_label, "rejected_unreadable")
                            continue
                        with m_stream:
                            raw_data, err_reason, timed_out = _read_bounded_member_stream(
                                m_stream,
                                compressed_ref_bytes=0,
                                archive_disk_bytes=archive_disk_bytes,
                                prior_total_bytes=total_extracted_bytes,
                                deadline=deadline,
                            )
                        if timed_out:
                            budget_exhausted = True
                            _append_skipped(safe_label, "aborted_cooperative_budget")
                            break
                        if err_reason is not None or raw_data is None:
                            _append_skipped(safe_label, err_reason or "rejected_unreadable")
                            if is_comp_tar or err_reason in (
                                "rejected_total_size_limit",
                                "rejected_decompression_bomb_ratio",
                            ):
                                break
                            continue
                        if len(raw_data) == 0:
                            _append_skipped(safe_label, "skipped_empty_file")
                            continue
                        _finalize_member(raw_name, raw_data)
        except _ArchiveStreamLimitError as lim_exc:
            if lim_exc.reason == "aborted_cooperative_budget":
                budget_exhausted = True
            _append_skipped("[tar_stream]", lim_exc.reason)
        except (
            tarfile.TarError,
            EOFError,
            OSError,
            lzma.LZMAError,
            zlib.error,
            *_ZSTD_ERRORS,
            IndexError,
            RecursionError,
            ValueError,
            UnicodeDecodeError,
            OverflowError,
        ) as exc:
            raise ValueError("Malformed or corrupted TAR archive") from exc

    else:
        stem = Path(original_filename).stem or "decompressed.bin"
        safe_label = redact_forensics_text(
            stem, compiled_custom=resolved_custom, max_output_chars=240
        )
        if not _is_entry_selected(0, stem, safe_label):
            return ArchiveExtractionOutcome(
                archive_format=fmt,
                extracted=[],
                skipped=[],
                total_extracted_bytes=0,
                raw_flag_candidates=[],
                budget_exhausted=False,
            )
        try:
            with _open_bounded_tar_or_stream(
                blob_path,
                fmt,
                archive_disk_bytes=archive_disk_bytes,
                max_total_bytes=MAX_TOTAL_EXTRACT_BYTES,
                deadline=deadline,
            ) as guard:
                raw_data, err_reason, timed_out = _read_bounded_member_stream(
                    guard,
                    compressed_ref_bytes=archive_disk_bytes,
                    archive_disk_bytes=archive_disk_bytes,
                    prior_total_bytes=0,
                    deadline=deadline,
                )
        except _ArchiveStreamLimitError as lim_exc:
            raw_data = None
            err_reason = lim_exc.reason
            timed_out = lim_exc.reason == "aborted_cooperative_budget"
        except Exception as exc:
            raise ValueError(f"Malformed or corrupted {fmt.upper()} compressed stream") from exc

        if timed_out:
            budget_exhausted = True
            skipped.append({"archive_entry": safe_label, "reason": "aborted_cooperative_budget"})
        elif err_reason is not None or raw_data is None:
            skipped.append({"archive_entry": safe_label, "reason": err_reason or "rejected_unreadable"})
        elif len(raw_data) == 0:
            skipped.append({"archive_entry": safe_label, "reason": "skipped_empty_file"})
        else:
            _finalize_member(stem, raw_data)

    return ArchiveExtractionOutcome(
        archive_format=fmt,
        extracted=extracted,
        skipped=skipped,
        total_extracted_bytes=total_extracted_bytes,
        raw_flag_candidates=raw_candidates,
        budget_exhausted=budget_exhausted,
    )
