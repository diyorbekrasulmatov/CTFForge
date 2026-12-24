"""Phase 8 Batch R1.3 security & resource-bound regression tests.

Covers:
- QA-H-01: Forensics child promotion is idempotent on (challenge_id, parent_file_id, sha256,
  original_filename): re-extraction/re-carving reuses existing children, adds no ChallengeFile rows,
  consumes no extra quota, and does not re-run auto-analysis.
- P6B-AUDIT-04: Aggregate decompression-ratio enforcement so many sub-16 KiB members cannot each slip
  under the per-entry small-output exemption (inspect, extract pre-check, and stream-level checks).
- P6A-CLEAN-02: Cooperative monotonic time budget for repeating-key XOR break with explicit
  truncation disclosure while still returning a best-effort first candidate.
"""

from __future__ import annotations

import io
import time
import uuid
import zipfile
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db.models import AnalysisRun, AuditLog, ChallengeFile, TimelineEvent
from engines.crypto import xor as xor_engine
from engines.crypto.xor import break_repeating_key_xor, repeating_key_xor
from engines.forensics import archives as arch


def _create_challenge_and_upload(
    cli: TestClient, csrf: str, *, title: str, filename: str, content: bytes
) -> tuple[str, str]:
    hdr = {"X-CSRF-Token": csrf}
    ch = cli.post("/api/v1/challenges", json={"title": title, "category": "forensics"}, headers=hdr)
    assert ch.status_code == 201, ch.text
    ch_id = str(ch.json()["id"])
    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers=hdr,
    )
    assert up.status_code == 201, up.text
    return ch_id, str(up.json()["id"])


def _zip_bytes(members: list[tuple[str, bytes]], *, level: int = 6) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=level) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def _used_bytes(app: FastAPI, ch_id: str) -> int:
    with app.state.session_factory() as db:
        return int(
            db.scalar(
                select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                    ChallengeFile.challenge_id == uuid.UUID(ch_id)
                )
            )
            or 0
        )


def _file_count(app: FastAPI, ch_id: str) -> int:
    with app.state.session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).select_from(ChallengeFile).where(
                    ChallengeFile.challenge_id == uuid.UUID(ch_id)
                )
            )
            or 0
        )


# ==============================================================================
# QA-H-01 — Idempotent Child Promotion
# ==============================================================================


def test_r13_qa_h_01_archive_and_carve_promotion_idempotent_no_quota_growth(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    members = [
        ("docs/readme.txt", b"R13 readme body alpha " * 10),
        ("docs/notes.txt", b"R13 notes body bravo " * 12),
        ("data.bin", bytes(range(200)) * 3),
    ]
    ch_id, fid = _create_challenge_and_upload(
        cli, csrf, title="R13Idempotent", filename="kids.zip", content=_zip_bytes(members)
    )
    url = f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive"

    first = cli.post(url, json={"mode": "extract", "max_files": 8}, headers=hdr)
    assert first.status_code == 200, first.text
    first_files = first.json()["extracted_files"]
    assert len(first_files) == 3
    assert not any(f.get("already_promoted") for f in first_files)
    first_ids = {f["challenge_file_id"] for f in first_files}

    files_after_first = _file_count(app, ch_id)
    used_after_first = _used_bytes(app, ch_id)
    assert files_after_first == 4  # parent + 3 children

    with app.state.session_factory() as db:
        runs_first = db.scalar(
            select(func.count()).select_from(AnalysisRun).where(
                AnalysisRun.file_id.in_([uuid.UUID(i) for i in first_ids])
            )
        )

    # Repeat extraction several times: identical child IDs, zero row/quota growth, no new analyses
    for _ in range(3):
        again = cli.post(url, json={"mode": "extract", "max_files": 8}, headers=hdr)
        assert again.status_code == 200, again.text
        again_files = again.json()["extracted_files"]
        assert {f["challenge_file_id"] for f in again_files} == first_ids
        assert all(f["already_promoted"] is True for f in again_files)
        assert all(f["auto_analyzed"] is False for f in again_files)
    assert _file_count(app, ch_id) == files_after_first
    assert _used_bytes(app, ch_id) == used_after_first
    with app.state.session_factory() as db:
        runs_after = db.scalar(
            select(func.count()).select_from(AnalysisRun).where(
                AnalysisRun.file_id.in_([uuid.UUID(i) for i in first_ids])
            )
        )
    assert runs_after == runs_first

    # Timeline/audit record promoted vs reused counts accurately
    with app.state.session_factory() as db:
        events = db.scalars(
            select(TimelineEvent)
            .where(
                TimelineEvent.challenge_id == uuid.UUID(ch_id),
                TimelineEvent.event_type == "forensics.archive.extract",
            )
            .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
        ).all()
        assert (events[0].details_json["promoted_count"], events[0].details_json["reused_count"]) == (3, 0)
        assert (events[1].details_json["promoted_count"], events[1].details_json["reused_count"]) == (0, 3)
        audits = db.scalars(
            select(AuditLog).where(AuditLog.action == "forensics.archive.extract")
        ).all()
        assert sorted((a.metadata_json["promoted_count"], a.metadata_json["reused_count"]) for a in audits)[0] == (0, 3)

    # Re-extraction still succeeds when the challenge quota is exactly full (nothing new to store)
    original_quota = app.state.settings.max_challenge_size_bytes
    app.state.settings.max_challenge_size_bytes = used_after_first
    try:
        full = cli.post(url, json={"mode": "extract", "max_files": 8}, headers=hdr)
        assert full.status_code == 200, full.text
        assert full.json()["challenge_quota_remaining_bytes"] == 0
        assert _file_count(app, ch_id) == files_after_first
    finally:
        app.state.settings.max_challenge_size_bytes = original_quota

    # A genuinely different member (new sha) under the same parent still promotes normally
    sel_url = f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/carve"
    c1 = cli.post(
        sel_url,
        json={"mode": "extract_slice", "offset": 0, "length": 64, "label": "slice_a.bin", "promote_to_challenge_file": True},
        headers=hdr,
    )
    assert c1.status_code == 200, c1.text
    c1_id = c1.json()["promoted_file"]["challenge_file_id"]
    count_after_carve = _file_count(app, ch_id)
    assert count_after_carve == files_after_first + 1
    c2 = cli.post(
        sel_url,
        json={"mode": "extract_slice", "offset": 0, "length": 64, "label": "slice_a.bin", "promote_to_challenge_file": True},
        headers=hdr,
    )
    assert c2.status_code == 200, c2.text
    assert c2.json()["promoted_file"]["challenge_file_id"] == c1_id
    assert c2.json()["promoted_file"]["already_promoted"] is True
    assert _file_count(app, ch_id) == count_after_carve
    # Same bytes, different label -> distinct key -> new child; same label, different bytes -> new child
    c3 = cli.post(
        sel_url,
        json={"mode": "extract_slice", "offset": 0, "length": 64, "label": "slice_b.bin", "promote_to_challenge_file": True},
        headers=hdr,
    )
    c4 = cli.post(
        sel_url,
        json={"mode": "extract_slice", "offset": 8, "length": 64, "label": "slice_a.bin", "promote_to_challenge_file": True},
        headers=hdr,
    )
    assert c3.status_code == 200 and c4.status_code == 200
    assert c3.json()["promoted_file"]["challenge_file_id"] != c1_id
    assert c4.json()["promoted_file"]["challenge_file_id"] != c1_id
    assert _file_count(app, ch_id) == count_after_carve + 2


def test_r13_qa_h_01_duplicate_members_in_one_batch_and_cross_parent_isolation(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}
    payload = b"R13 duplicated member body " * 8
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            zf.writestr("dup.txt", payload)
            zf.writestr("dup.txt", payload)
            zf.writestr("dup.txt", payload + b"different")
    ch_id, fid = _create_challenge_and_upload(
        cli, csrf, title="R13Dup", filename="dups.zip", content=buf.getvalue()
    )
    resp = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "max_files": 8},
        headers=hdr,
    )
    assert resp.status_code == 200, resp.text
    recs = resp.json()["extracted_files"]
    assert len(recs) == 3
    # Two identical (name, sha) members collapse to one ChallengeFile; the differing body is distinct
    assert len({r["challenge_file_id"] for r in recs}) == 2
    assert sum(1 for r in recs if r.get("already_promoted")) == 1
    assert _file_count(app, ch_id) == 3  # parent + 2 distinct children

    # Same archive bytes uploaded as a second parent keep their own children (key includes parent_file_id)
    up2 = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("dups_copy.zip", buf.getvalue() + b"", "application/octet-stream")},
        headers=hdr,
    )
    assert up2.status_code == 201, up2.text
    fid2 = str(up2.json()["id"])
    resp2 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid2}/archive",
        json={"mode": "extract", "max_files": 8},
        headers=hdr,
    )
    assert resp2.status_code == 200, resp2.text
    ids1 = {r["challenge_file_id"] for r in recs}
    ids2 = {r["challenge_file_id"] for r in resp2.json()["extracted_files"]}
    assert ids1.isdisjoint(ids2)


# ==============================================================================
# P6B-AUDIT-04 — Aggregate Archive Ratio Protection
# ==============================================================================


def test_r13_p6b_audit_04_aggregate_ratio_blocks_many_small_high_ratio_members(
    tmp_path: Path,
) -> None:
    # 32 members of 16,000 B zeros: each below the 16,384 B per-entry exemption, aggregate 512,000 B
    bomb = _zip_bytes([(f"a{i:02d}", b"\x00" * 16_000) for i in range(32)], level=9)
    bomb_path = tmp_path / "many_small.zip"
    bomb_path.write_bytes(bomb)
    assert 16_000 < arch._RATIO_ENFORCE_THRESHOLD_BYTES
    assert (32 * 16_000) / len(bomb) > arch.MAX_EXPANSION_RATIO  # precondition: true aggregate bomb

    ext = arch.extract_forensics_archive(bomb_path, "many_small.zip", max_files=32)
    assert ext.total_extracted_bytes <= arch._RATIO_ENFORCE_THRESHOLD_BYTES
    assert len(ext.extracted) <= 1
    assert len(ext.skipped) >= 31
    assert all(s["reason"] == "rejected_decompression_bomb_ratio" for s in ext.skipped)

    ins, _ = arch.inspect_forensics_archive(bomb_path, "many_small.zip")
    assert any("100:1" in w for w in ins["warnings"])
    assert all(e["bomb_indicator"] is True and e["extractable"] is False for e in ins["entries"])

    # Selected-entries subset whose declared aggregate is within ratio is still accepted
    subset = arch.extract_forensics_archive(
        bomb_path, "many_small.zip", selected_entries=["a00"], max_files=1
    )
    assert [m.sanitized_filename for m in subset.extracted] == ["a00"]

    # Benign control: many small, genuinely low-ratio members extract normally
    benign_members = [(f"f{i:02d}.txt", (f"benign member {i} " * 40 + str(i * 7919)).encode()) for i in range(20)]
    benign_path = tmp_path / "benign.zip"
    benign_path.write_bytes(_zip_bytes(benign_members))
    ok = arch.extract_forensics_archive(benign_path, "benign.zip", max_files=32)
    assert len(ok.extracted) == 20
    ok_ins, _ = arch.inspect_forensics_archive(benign_path, "benign.zip")
    assert not any("100:1" in w for w in ok_ins["warnings"])
    assert all(e["extractable"] for e in ok_ins["entries"])


def test_r13_p6b_audit_04_stream_level_aggregate_check_catches_spoofed_headers() -> None:
    deadline = time.monotonic() + 30
    # Entry itself is far below 16 KiB (per-entry gate not reached) but prior aggregate already violates ratio
    data, reason, timed_out = arch._read_bounded_member_stream(
        io.BytesIO(b"A" * 8_000),
        compressed_ref_bytes=100,
        archive_disk_bytes=1_000,
        prior_total_bytes=500_000,
        deadline=deadline,
    )
    assert data is None and reason == "rejected_decompression_bomb_ratio" and timed_out is False

    # Cumulative compressed-bytes aggregate check catches multi-member high-ratio output even in a larger outer file
    data_comp, reason_comp, timed_out_comp = arch._read_bounded_member_stream(
        io.BytesIO(b"A" * 8_000),
        compressed_ref_bytes=32,
        archive_disk_bytes=10_000,
        prior_total_bytes=16_000,
        prior_compressed_bytes=32,
        deadline=deadline,
    )
    assert data_comp is None and reason_comp == "rejected_decompression_bomb_ratio" and timed_out_comp is False

    # Within ratio -> still returns the bytes; tiny totals below the aggregate threshold are exempt
    data_ok, reason_ok, _ = arch._read_bounded_member_stream(
        io.BytesIO(b"B" * 8_000),
        compressed_ref_bytes=100,
        archive_disk_bytes=1_000,
        prior_total_bytes=0,
        deadline=deadline,
    )
    assert data_ok == b"B" * 8_000 and reason_ok is None

    assert arch._aggregate_ratio_exceeded(16_384, 1) is False
    assert arch._aggregate_ratio_exceeded(16_385, 163) is True
    assert arch._aggregate_ratio_exceeded(500_000, 5_000) is False
    assert arch._aggregate_ratio_exceeded(500_001, 5_000) is True


def test_r13_p6b_audit_04_api_extract_caps_aggregate_bomb_and_stays_idempotent(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    bomb = _zip_bytes([(f"a{i:02d}", b"\x00" * 16_000) for i in range(32)], level=9)
    ch_id, fid = _create_challenge_and_upload(
        cli, csrf, title="R13AggBomb", filename="agg.zip", content=bomb
    )
    before = _file_count(app, ch_id)
    resp = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "max_files": 32},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_extracted_bytes"] <= arch._RATIO_ENFORCE_THRESHOLD_BYTES
    assert len(body["extracted_files"]) <= 1
    assert len(body["skipped_entries"]) >= 31
    assert all(s["reason"] == "rejected_decompression_bomb_ratio" for s in body["skipped_entries"])
    after_first = _file_count(app, ch_id)
    assert after_first - before == len(body["extracted_files"])

    # Repeat extraction stays idempotent and promotes 0 additional ChallengeFile rows
    repeat = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "max_files": 32},
        headers={"X-CSRF-Token": csrf},
    )
    assert repeat.status_code == 200, repeat.text
    assert _file_count(app, ch_id) == after_first


# ==============================================================================
# P6A-CLEAN-02 — XOR Repeating-Key Break Time Budget
# ==============================================================================


def _worst_case_ciphertext() -> bytes:
    pt = (b"The quick brown fox jumps over the lazy dog. CTF{x} " * 200)[:8192]
    return repeating_key_xor(pt, b"abcdefghijklmnopqrstuvwx")


def test_r13_p6a_clean_02_budget_bounds_latency_and_discloses_truncation() -> None:
    ct = _worst_case_ciphertext()

    # Zero budget: still completes exactly one best-ranked candidate, then truncates with disclosure
    t0 = time.monotonic()
    res = break_repeating_key_xor(ct, time_budget_seconds=0.0)
    assert time.monotonic() - t0 < 1.5
    assert res["best"] is not None
    assert res["budget_exhausted"] is True and res["truncated"] is True
    assert res["keysizes_evaluated"] == 1 < res["keysizes_planned"]
    assert len(res["candidates"]) == 1

    # Default budget bounds the worst case (24-byte key, 8,192 B) well below the unbounded multi-second cost
    t1 = time.monotonic()
    full_default = break_repeating_key_xor(ct)
    elapsed = time.monotonic() - t1
    assert elapsed < xor_engine._REPEATING_KEY_BREAK_BUDGET_SECONDS + 1.0
    assert full_default["best"] is not None
    assert full_default["keysizes_evaluated"] >= 1

    # Generous budget completes every planned key size, with no truncation
    generous = break_repeating_key_xor(ct, time_budget_seconds=120.0)
    assert generous["budget_exhausted"] is False and generous["truncated"] is False
    assert generous["keysizes_evaluated"] == generous["keysizes_planned"]
    assert generous["keysizes_evaluated"] >= full_default["keysizes_evaluated"]


def test_r13_p6a_clean_02_quality_preserved_for_normal_inputs_and_api_discloses(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    prose = ("In XOR analysis repeated keys align across blocks modulo keysize. " * 200)[:8192]
    ct = repeating_key_xor(prose.encode(), b"K3y99")

    # Direct engine: default budget still recovers the 5-byte key from a max-size input
    # (the best-ranked key sizes are solved first, so truncation under budget does not lose the key)
    direct = break_repeating_key_xor(ct)
    assert direct["best"]["key_utf8"] == "K3y99"
    assert direct["truncated"] == direct["budget_exhausted"]

    # With a generous budget the same input completes untruncated with the same best key
    complete = break_repeating_key_xor(ct, time_budget_seconds=120.0)
    assert complete["best"]["key_utf8"] == "K3y99" and complete["budget_exhausted"] is False

    # API: same input, default settings, key recovered and disclosure fields present
    ok = cli.post(
        "/api/v1/crypto/xor",
        json={"mode": "repeating_key_break", "input_data": ct.hex(), "input_format": "hex"},
        headers=hdr,
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["best"]["key_utf8"] == "K3y99"
    assert "budget_exhausted" in ok.json() and "truncated" in ok.json()

    # API under a tiny budget on the 24-byte worst case: fast, 200, truncation disclosed
    monkeypatch.setattr(xor_engine, "_REPEATING_KEY_BREAK_BUDGET_SECONDS", 0.2)
    t0 = time.monotonic()
    tight = cli.post(
        "/api/v1/crypto/xor",
        json={
            "mode": "repeating_key_break",
            "input_data": _worst_case_ciphertext().hex(),
            "input_format": "hex",
        },
        headers=hdr,
    )
    assert tight.status_code == 200, tight.text
    assert time.monotonic() - t0 < 2.0
    assert tight.json()["budget_exhausted"] is True
    assert tight.json()["truncated"] is True
    assert tight.json()["best"] is not None

    # Existing bounds preserved: >8,192 bytes and <8 bytes still rejected with 400
    too_big = cli.post(
        "/api/v1/crypto/xor",
        json={"mode": "repeating_key_break", "input_data": "00" * 8193, "input_format": "hex"},
        headers=hdr,
    )
    assert too_big.status_code == 400
    too_small = cli.post(
        "/api/v1/crypto/xor",
        json={"mode": "repeating_key_break", "input_data": "0011", "input_format": "hex"},
        headers=hdr,
    )
    assert too_small.status_code == 400
