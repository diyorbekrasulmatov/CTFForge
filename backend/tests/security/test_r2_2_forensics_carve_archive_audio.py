"""R2.2 security & correctness regression tests for Forensics Lab (QA-H-04, QA-H-06)."""

from __future__ import annotations

import io
import struct
import tarfile
import wave
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image

from engines.forensics import (
    extract_forensics_archive,
    inspect_forensics_archive,
    run_audio_forensics,
    scan_carvable_objects,
)


def _hdr(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def _create_challenge_and_upload(
    cli: TestClient,
    csrf: str,
    *,
    title: str,
    filename: str,
    content: bytes,
    flag_format_regex: str | None = None,
) -> tuple[str, str]:
    body: dict[str, Any] = {"title": title, "category": "forensics"}
    if flag_format_regex is not None:
        body["flag_format_regex"] = flag_format_regex
    ch_resp = cli.post("/api/v1/challenges", json=body, headers=_hdr(csrf))
    assert ch_resp.status_code == 201, ch_resp.text
    ch_id = str(ch_resp.json()["id"])

    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers=_hdr(csrf),
    )
    assert up_resp.status_code == 201, up_resp.text
    return ch_id, str(up_resp.json()["id"])


def _make_pcm_wav_bytes(samples: np.ndarray, *, sr: int = 8000, sampwidth: int = 2) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sr)
        wf.writeframes(samples.tobytes())
    return buf.getvalue()


def _make_ieee_float_wav_bytes(sr: int = 8000) -> bytes:
    samples = np.linspace(-0.5, 0.5, 512, dtype="<f4").tobytes()
    data_sz = len(samples)
    fmt_chunk = struct.pack("<4sIHHIIHH", b"fmt ", 16, 3, 1, sr, sr * 4, 4, 32)
    data_chunk = struct.pack("<4sI", b"data", data_sz) + samples
    riff_sz = 4 + len(fmt_chunk) + len(data_chunk)
    return struct.pack("<4sI4s", b"RIFF", riff_sz, b"WAVE") + fmt_chunk + data_chunk


# ---------------------------------------------------------------------------
# QA-H-04: Carve scanner must report embedded signature starting right at EOF
# ---------------------------------------------------------------------------


def test_r22_qa_h_04_carve_detects_embedded_signatures_immediately_at_primary_eof(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # 1. PNG + ZIP appended immediately at IEND EOF offset
    png_buf = io.BytesIO()
    Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8), mode="RGB").save(png_buf, format="PNG")
    png_bytes = png_buf.getvalue()

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hidden/secret.txt", b"embedded zip directly after IEND")
    zip_bytes = zip_buf.getvalue()

    poly_png = tmp_path / "png_then_zip.png"
    poly_png.write_bytes(png_bytes + zip_bytes)

    scan = scan_carvable_objects(poly_png)
    at_eof = [c for c in scan["candidates"] if c["offset"] == len(png_bytes)]
    kinds_at_eof = {c["kind"]: c for c in at_eof}
    assert "trailing_data" in kinds_at_eof
    assert "zip" in kinds_at_eof, "Embedded ZIP starting right at PNG IEND offset must not be suppressed"
    assert kinds_at_eof["zip"]["length"] == len(zip_bytes)
    assert kinds_at_eof["zip"]["exact_bounds"] is True

    # API carve scan endpoint returns both hits cleanly
    ch_id, fid = _create_challenge_and_upload(
        cli,
        csrf,
        title="R22 Carve EOF Polyglot",
        filename="polyglot.png",
        content=png_bytes + zip_bytes,
    )
    api_scan = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/carve",
        json={"mode": "scan"},
        headers=_hdr(csrf),
    )
    assert api_scan.status_code == 200, api_scan.text
    api_eof_kinds = {
        c["kind"] for c in api_scan.json()["candidates"] if c["offset"] == len(png_bytes)
    }
    assert {"trailing_data", "zip"}.issubset(api_eof_kinds)

    # 2. JPEG + PNG appended immediately at EOI (0xFFD9)
    jpeg_buf = io.BytesIO()
    Image.fromarray(np.full((8, 8, 3), 120, dtype=np.uint8), mode="RGB").save(jpeg_buf, format="JPEG")
    jpeg_bytes = jpeg_buf.getvalue()
    eoi_pos = jpeg_bytes.find(b"\xff\xd9", 4)
    assert eoi_pos != -1
    jpeg_prefix = jpeg_bytes[: eoi_pos + 2]

    poly_jpg = tmp_path / "jpg_then_png.jpg"
    poly_jpg.write_bytes(jpeg_prefix + png_bytes)
    jpg_scan = scan_carvable_objects(poly_jpg)
    jpg_eof_kinds = {c["kind"] for c in jpg_scan["candidates"] if c["offset"] == len(jpeg_prefix)}
    assert {"trailing_data", "png"}.issubset(jpg_eof_kinds)

    # 3. RIFF/WAVE + ZIP appended immediately at riff_end
    wav_bytes = _make_pcm_wav_bytes(np.zeros(64, dtype="<i2"), sampwidth=2)
    poly_wav = tmp_path / "wav_then_zip.wav"
    poly_wav.write_bytes(wav_bytes + zip_bytes)
    wav_scan = scan_carvable_objects(poly_wav)
    wav_eof_kinds = {c["kind"] for c in wav_scan["candidates"] if c["offset"] == len(wav_bytes)}
    assert {"trailing_data", "zip"}.issubset(wav_eof_kinds)


# ---------------------------------------------------------------------------
# QA-H-06 Part A: Masked archive names must select independently by entry_index
# ---------------------------------------------------------------------------


def test_r22_qa_h_06_masked_archive_entries_select_independently_by_entry_index(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    name_a = "CTF{alpha_hidden_name_111}.txt"
    name_b = "CTF{beta_hidden_name_222}.txt"
    body_a = b"FIRST_ARCHIVE_MEMBER_PAYLOAD"
    body_b = b"SECOND_ARCHIVE_MEMBER_LONGER_PAYLOAD"

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name_a, body_a)
        zf.writestr(name_b, body_b)
    zip_bytes = zip_buf.getvalue()

    ch_id, fid = _create_challenge_and_upload(
        cli,
        csrf,
        title="R22 Archive Masked Collision",
        filename="masked_entries.zip",
        content=zip_bytes,
    )

    ins = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "inspect"},
        headers=_hdr(csrf),
    )
    assert ins.status_code == 200, ins.text
    ins_json = ins.json()
    entries = ins_json["entries"]
    assert len(entries) == 2
    assert entries[0]["name"] == entries[1]["name"] == "CTF{***REDACTED***}.txt"
    assert [e["entry_index"] for e in entries] == [0, 1]
    assert "alpha_hidden_name_111" not in ins.text
    assert "beta_hidden_name_222" not in ins.text

    # Select ONLY entry_index=1 (the second identically-masked file)
    ext1 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "selected_entry_indices": [1], "max_files": 16},
        headers=_hdr(csrf),
    )
    assert ext1.status_code == 200, ext1.text
    files1 = ext1.json()["extracted_files"]
    assert len(files1) == 1
    assert files1[0]["size_bytes"] == len(body_b)
    dl1 = cli.get(f"/api/v1/challenges/{ch_id}/files/{files1[0]['challenge_file_id']}/download")
    assert dl1.content == body_b

    # Select ONLY entry_index=0 (the first identically-masked file)
    ext0 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "selected_entry_indices": [0], "max_files": 16},
        headers=_hdr(csrf),
    )
    assert ext0.status_code == 200, ext0.text
    files0 = ext0.json()["extracted_files"]
    assert len(files0) == 1
    assert files0[0]["size_bytes"] == len(body_a)
    dl0 = cli.get(f"/api/v1/challenges/{ch_id}/files/{files0[0]['challenge_file_id']}/download")
    assert dl0.content == body_a

    # Negative or out-of-range selected_entry_indices rejected cleanly with 422
    bad_idx = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
        json={"mode": "extract", "selected_entry_indices": [-1], "max_files": 16},
        headers=_hdr(csrf),
    )
    assert bad_idx.status_code == 422

    # TAR inspect & extract by entry_index also preserves index symmetry
    tar_path = tmp_path / "masked.tar"
    with tarfile.open(tar_path, "w") as tf:
        for nm, data in ((name_a, body_a), (name_b, body_b)):
            ti = tarfile.TarInfo(nm)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    tar_ins, _ = inspect_forensics_archive(tar_path, "masked.tar")
    assert [e["entry_index"] for e in tar_ins["entries"]] == [0, 1]
    tar_ext = extract_forensics_archive(tar_path, "masked.tar", selected_entry_indices=[1])
    assert len(tar_ext.extracted) == 1
    assert tar_ext.extracted[0].scrubbed_bytes == body_b


# ---------------------------------------------------------------------------
# QA-H-06 Part B: Bounded WAV Integer-PCM LSB extraction & redaction
# ---------------------------------------------------------------------------


def test_r22_qa_h_06_audio_pcm_lsb_extraction_redacts_flags_and_rejects_float(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    default_flag = "CTF{wav_pcm_lsb_secret_901}"
    custom_flag = "AUDTOK-112233-END"
    payload = b"WAV_HDR:" + default_flag.encode("ascii") + b":MID:" + custom_flag.encode("ascii") + b":TAIL"
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))

    # Embed bitstream into bit_plane=0 of 16-bit integer PCM WAV
    carrier = np.full(len(bits) + 64, 1000, dtype=np.int16)
    unsigned_view = carrier.view(np.uint16)
    unsigned_view[: len(bits)] = (unsigned_view[: len(bits)] & np.uint16(0xFFFE)) | bits.astype(np.uint16)
    wav_16 = _make_pcm_wav_bytes(carrier, sampwidth=2)

    ch_id, wav_fid = _create_challenge_and_upload(
        cli,
        csrf,
        title="R22 Audio PCM LSB",
        filename="stego_16bit.wav",
        content=wav_16,
        flag_format_regex=r"AUDTOK-[0-9]{6}-END",
    )

    api_lsb = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{wav_fid}/audio",
        json={
            "mode": "lsb_extract",
            "channel": 0,
            "start_sec": 0.0,
            "bit_plane": 0,
            "bit_order": "msb_first",
            "max_output_bytes": 256,
        },
        headers=_hdr(csrf),
    )
    assert api_lsb.status_code == 200, api_lsb.text
    lsb_json = api_lsb.json()
    assert lsb_json["mode"] == "lsb_extract"
    assert lsb_json["redacted_spans_count"] == 2
    assert "WAV_HDR:" in lsb_json["utf8_preview"]
    assert ":TAIL" in lsb_json["utf8_preview"]
    assert "wav_pcm_lsb_secret_901" not in api_lsb.text
    assert "112233" not in api_lsb.text

    # Confirm both flags were vaulted encrypted on the challenge
    flags_list = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags_list) == 2

    # 8-bit and 24-bit integer PCM LSB extraction also recover exact payloads
    samples_8 = np.full(len(bits) + 32, 128, dtype=np.uint8)
    samples_8[: len(bits)] = (samples_8[: len(bits)] & np.uint8(0xFE)) | bits
    wav_8 = _make_pcm_wav_bytes(samples_8, sampwidth=1)
    ch8, fid8 = _create_challenge_and_upload(
        cli, csrf, title="R22 Audio 8bit", filename="stego_8bit.wav", content=wav_8
    )
    res8 = cli.post(
        f"/api/v1/forensics/challenges/{ch8}/files/{fid8}/audio",
        json={"mode": "lsb_extract", "bit_plane": 0, "bit_order": "msb_first", "max_output_bytes": 128},
        headers=_hdr(csrf),
    )
    assert res8.status_code == 200
    assert "WAV_HDR:" in res8.json()["utf8_preview"]
    assert "wav_pcm_lsb_secret_901" not in res8.text

    # 24-bit little-endian PCM directly via engine
    buf_24 = io.BytesIO()
    raw_24 = bytearray((len(bits) + 16) * 3)
    for i, b in enumerate(bits):
        raw_24[i * 3] = int(b)
    with wave.open(buf_24, "wb") as wf24:
        wf24.setnchannels(1)
        wf24.setsampwidth(3)
        wf24.setframerate(8000)
        wf24.writeframes(bytes(raw_24))
    tmp_wav_24 = Path("/tmp/r22_test_24bit_lsb.wav")
    tmp_wav_24.write_bytes(buf_24.getvalue())
    try:
        res24, cands24 = run_audio_forensics(tmp_wav_24, mode="lsb_extract", bit_plane=0, max_output_bytes=128)
        assert "WAV_HDR:" in res24["utf8_preview"]
        assert default_flag in cands24
        assert "wav_pcm_lsb_secret_901" not in res24["utf8_preview"]
    finally:
        tmp_wav_24.unlink(missing_ok=True)

    # IEEE float WAV returns 400 ValueError cleanly on lsb_extract
    float_wav = _make_ieee_float_wav_bytes()
    chf, fidf = _create_challenge_and_upload(
        cli, csrf, title="R22 Float WAV", filename="float.wav", content=float_wav
    )
    res_float = cli.post(
        f"/api/v1/forensics/challenges/{chf}/files/{fidf}/audio",
        json={"mode": "lsb_extract"},
        headers=_hdr(csrf),
    )
    assert res_float.status_code == 400
    assert "integer pcm" in res_float.json()["error"]["message"].lower()

    # Flag straddling max_output_bytes boundary is redacted fail-closed across full LSB lookahead
    straddle_pad = b"A" * 58  # places flag straddling the 64-byte cutoff
    straddle_flag = "CTF{straddle_64b_boundary_99}"
    straddle_payload = straddle_pad + straddle_flag.encode("ascii") + b":END"
    s_bits = np.unpackbits(np.frombuffer(straddle_payload, dtype=np.uint8))
    s_carrier = np.full(len(s_bits) + 64, 500, dtype=np.int16)
    s_u16 = s_carrier.view(np.uint16)
    s_u16[: len(s_bits)] = (s_u16[: len(s_bits)] & np.uint16(0xFFFE)) | s_bits.astype(np.uint16)
    tmp_straddle = Path("/tmp/r22_test_straddle_lsb.wav")
    tmp_straddle.write_bytes(_make_pcm_wav_bytes(s_carrier, sampwidth=2))
    try:
        s_res, s_cands = run_audio_forensics(tmp_straddle, mode="lsb_extract", max_output_bytes=64)
        assert straddle_flag in s_cands
        assert s_res["extracted_bytes_count"] == 64
        assert "straddle_64b_boundary_99" not in s_res["utf8_preview"]
        assert "straddle_64b_boundary_99" not in s_res["hex_preview"]
    finally:
        tmp_straddle.unlink(missing_ok=True)
