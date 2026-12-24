"""Explicit boundary assertions from the R13 independent control review."""

import struct
import uuid
import zlib

import pytest
from sqlalchemy import select

from app.api.v1.analysis import get_latest_analysis
from app.api.v1.challenges import list_challenge_files
from app.db.base import utc_now
from app.db.models import AnalysisRun, Challenge, ChallengeFile, User
from engines.crypto.encodings import _bounded_zlib_decompress
from engines.forensics.audio_stego import run_audio_forensics
from engines.forensics.pcap import run_pcap_forensics


def test_equal_timestamps_use_descending_id(app):
    when = utc_now()
    with app.state.session_factory() as db:
        actor = db.scalar(select(User).where(User.role == "member"))
        ch = Challenge(title="order", slug="order", created_by=actor.id)
        db.add(ch)
        db.flush()
        ids = [uuid.UUID(int=n) for n in (1, 3, 2)]
        for fid in ids:
            db.add(ChallengeFile(
                id=fid, challenge_id=ch.id, created_at=when, original_filename="sample.txt",
                sha256="a"*64, md5="a"*32, sha1="a"*40, size_bytes=1,
                detected_mime="text/plain", storage_relpath="sample",
            ))
        db.flush()
        for rid in ids:
            db.add(AnalysisRun(id=rid, challenge_id=ch.id, file_id=ids[0], created_at=when))
        db.flush()
        rows = list_challenge_files(ch.id, actor, db)["items"]
        assert [row.id for row in rows] == sorted(ids, reverse=True)
        assert get_latest_analysis(ch.id, ids[0], actor, db).id == max(ids)


def test_zlib_exact_limit_overflow_and_incomplete_input():
    sample = b"x" * 262_144
    packed = zlib.compress(sample)
    assert _bounded_zlib_decompress(packed) == sample
    for rejected in (zlib.compress(sample + b"x"), packed[:-1]):
        with pytest.raises(ValueError):
            _bounded_zlib_decompress(rejected)


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_info_binary_metadata_is_scanned_before_decoding(tmp_path, encoding):
    marker = "CASE_" + str(122 + 1)
    value = marker.encode(encoding)
    field = b"INAM" + struct.pack("<I", len(value)) + value
    chunks = b"LIST" + struct.pack("<I", 4 + len(field)) + b"INFO" + field
    fmt = b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
    body = b"WAVE" + fmt + chunks + b"data" + struct.pack("<I", 4) + bytes(4)
    path = tmp_path / "test.wav"
    path.write_bytes(b"RIFF" + struct.pack("<I", len(body)) + body)
    result, candidates = run_audio_forensics(path, flag_regex=r"CASE_[0-9]{3}")
    assert marker in candidates
    assert marker not in str(result).replace("\\x00", "")


@pytest.mark.parametrize("more,missing", [(False, 0), (True, 0), (False, 16)])
def test_udp_stream_truncation_matches_summary(tmp_path, more, missing):
    # Isolate the IPv4 more-fragments bit from the capture-length indicator.
    udp = struct.pack("!HHHH", 12345, 6789, 16 + missing, 0) + b"12345678"
    ip = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(udp) + missing, 1,
                     0x2000 if more else 0, 64, 17, 0, 1, 2)
    packet = bytes(12) + bytes.fromhex("0800") + ip + udp
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path = tmp_path / "udp.pcap"
    path.write_bytes(header + struct.pack("<IIII", 1, 0, len(packet), len(packet) + missing) + packet)
    summary, _ = run_pcap_forensics(path, mode="summary")
    stream, _ = run_pcap_forensics(path, mode="stream")
    assert summary["streams"][0]["truncated"] == stream["stream_truncated"] == bool(more or missing)
