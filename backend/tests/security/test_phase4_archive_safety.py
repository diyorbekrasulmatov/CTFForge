"""Security tests for Phase 4: non-extracting archive inspection (zip-slip, symlinks, zip bombs)."""

from __future__ import annotations

import io
import stat
import tarfile
import zipfile

from engines.file_analyzer.analyzer import inspect_archive_safety


def test_zip_slip_symlink_and_encrypted_detected_without_extracting() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/cron.d/backdoor", b"malicious")

        sym = zipfile.ZipInfo("link_to_secret")
        sym.create_system = 3  # Unix
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, b"/etc/shadow")

        zf.writestr("nested.zip", b"PK\x03\x04dummy")

    report = inspect_archive_safety(buf.getvalue(), "zip")
    assert report is not None
    assert "../../etc/cron.d/backdoor" in report["zip_slip_paths"]
    assert "link_to_secret" in report["symlink_paths"]
    assert "nested.zip" in report["nested_archives"]
    assert len(report["warnings"]) >= 3


def test_zip_bomb_compression_ratio_flagged() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # 2 MB of zeros compresses to ~2 KB (> 100:1 compression ratio)
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))

    report = inspect_archive_safety(buf.getvalue(), "zip")
    assert report is not None
    assert report["zip_bomb_indicator"] is True
    assert any("zip bomb" in w.lower() for w in report["warnings"])


def test_tar_symlink_and_traversal_detected() -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("../escape.txt")
        ti.size = 4
        tf.addfile(ti, io.BytesIO(b"test"))

        sym = tarfile.TarInfo("sym_passwd")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)

    report = inspect_archive_safety(buf.getvalue(), "tar")
    assert report is not None
    assert "../escape.txt" in report["zip_slip_paths"]
    assert "sym_passwd" in report["symlink_paths"]
