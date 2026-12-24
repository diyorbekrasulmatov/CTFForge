"""Regression test suite for Phase 6b security audit findings P6B-AUDIT-01 through P6B-AUDIT-09."""

from __future__ import annotations

import io
import struct
import wave
import zipfile
from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin

from engines.forensics.redaction import redact_flags_in_bytes


def _create_challenge_and_upload(
    cli: TestClient,
    csrf: str,
    *,
    title: str = "P6BRemediation",
    flag_regex: str | None = None,
    filename: str = "artifact.bin",
    content: bytes = b"benign bytes",
) -> tuple[str, str]:
    body: dict[str, object] = {"title": title, "category": "forensics"}
    if flag_regex is not None:
        body["flag_format_regex"] = flag_regex
    ch_resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert ch_resp.status_code == 201, ch_resp.text
    ch_id = str(ch_resp.json()["id"])

    f_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert f_resp.status_code == 201, f_resp.text
    return ch_id, str(f_resp.json()["id"])


def test_p6b_audit_01_strings_offset_and_4mib_boundary_redaction(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # Build payload with:
    # - benign string at offset 0
    # - flag at offset 20 ("CTF{offset_straddle_secret_01}")
    # - benign string at offset 60 ("NORMAL_SEARCHABLE_MARKER_77")
    # - flag crossing the exact 4 MiB (4_194_304) scan window boundary
    head = (
        b"BENIGN_START_00\x00\x00\x00\x00\x00"  # 20 bytes
        + b"CTF{offset_straddle_secret_01}\x00\x00"  # 20..50 (+2 NULs = 52)
        + b"\x00" * 8  # 52..60
        + b"NORMAL_SEARCHABLE_MARKER_77\x00"  # 60..88
    )
    boundary_pos = 4_194_296  # starts 8 bytes before 4_194_304, ends after 4_194_304
    filler_len = boundary_pos - len(head)
    boundary_flag = b"CTF{crosses_four_mib_window_secret_02}"
    tail = b"\x00\x00AFTER_4MIB_MARKER_99\x00"
    blob = head + (b"\x00" * filler_len) + boundary_flag + tail

    ch_id, file_id = _create_challenge_and_upload(
        cli, csrf, title="Audit01Strings", filename="strings_boundary.bin", content=blob
    )

    # 1. Exact exploit from PROBE_1: offset_start = flag_offset + 1 (21)
    r_plus1 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/strings",
        json={"offset_start": 21, "min_len": 3},
        headers=hdr,
    )
    assert r_plus1.status_code == 200
    d_plus1 = r_plus1.json()
    dump_plus1 = str(d_plus1)
    assert "offset_straddle_secret_01" not in dump_plus1
    assert "TF{offset_straddle" not in dump_plus1

    # 2. Flag begins before offset_start (20) and ends after offset_start (30)
    r_mid = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/strings",
        json={"offset_start": 30, "min_len": 4},
        headers=hdr,
    )
    assert r_mid.status_code == 200
    d_mid = r_mid.json()
    assert "offset_straddle_secret_01" not in str(d_mid)
    # Normal non-flag string at offset 60 remains searchable with exact reported offset!
    marker_hits = [e for e in d_mid["entries"] if e["value"] == "NORMAL_SEARCHABLE_MARKER_77"]
    assert len(marker_hits) == 1
    assert marker_hits[0]["offset"] == 60

    # 3. Flag crossing the 4 MiB boundary is redacted in both window 0 and window 1 (offset_start=4_194_304)
    r_w0 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/strings",
        json={"offset_start": 0, "min_len": 4, "max_results": 500},
        headers=hdr,
    ).json()
    assert "crosses_four_mib_window_secret_02" not in str(r_w0)
    w0_b_hits = [e for e in r_w0["entries"] if e["offset"] == boundary_pos]
    assert len(w0_b_hits) == 1
    assert w0_b_hits[0]["value"] == "CTF{***REDACTED***}"

    r_w1 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/strings",
        json={"offset_start": 4_194_304, "min_len": 4},
        headers=hdr,
    ).json()
    assert "crosses_four_mib_window_secret_02" not in str(r_w1)
    after_hits = [e for e in r_w1["entries"] if e["value"] == "AFTER_4MIB_MARKER_99"]
    assert len(after_hits) == 1
    assert after_hits[0]["offset"] == boundary_pos + len(boundary_flag) + 2


def test_p6b_audit_02_long_unbounded_custom_flags_utf16_tabs_non_ascii_and_utf8(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}
    custom_rx = r"MYCTF\{[A-Za-z0-9_]+\}"

    # 1. Unit check: UTF-16LE/BE with tabs + non-ASCII + odd/even alignment + clean UTF-8 + multiple flags
    u8_flag = "CTF{utf8_café_Ω_secret}"
    u16le_tab = "CTF{u16le_tab\tsecret_01}"
    u16be_tab = "FLAG{u16be_tab\tsecret_02}"
    u16le_uni = "HTB{u16le_café_Ω_🔑_03}"
    u16be_uni = "picoCTF{u16be_café_Ω_04}"
    long_custom = "MYCTF{LONG_CUSTOM_CORE_" + ("Q" * 1300) + "_TAIL}"

    multi_buf = (
        b"HDR:"
        + u8_flag.encode("utf-8")
        + b"\xff"  # odd alignment
        + u16le_tab.encode("utf-16-le")
        + b"\xfe"
        + u16be_tab.encode("utf-16-be")
        + b"\xfd\xfc"  # flips parity again
        + u16le_uni.encode("utf-16-le")
        + b"\xfb"
        + u16be_uni.encode("utf-16-be")
        + b":"
        + long_custom.encode("ascii")
        + b":END"
    )
    red_multi = redact_flags_in_bytes(multi_buf, custom_regex=custom_rx)
    assert len(red_multi.redacted_bytes) == len(multi_buf)
    assert red_multi.redacted_bytes.startswith(b"HDR:")
    assert red_multi.redacted_bytes.endswith(b":END")
    assert set(red_multi.flag_candidates) == {
        u8_flag,
        u16le_tab,
        u16be_tab,
        u16le_uni,
        u16be_uni,
        long_custom,
    }
    # Verify valid UTF-8 was vaulted cleanly without Latin-1 mojibake ('Ã©')
    assert all("Ã" not in c for c in red_multi.flag_candidates)
    assert b"u16le_tab" not in red_multi.redacted_bytes
    assert "u16le_tab".encode("utf-16-le") not in red_multi.redacted_bytes
    assert "u16be_tab".encode("utf-16-be") not in red_multi.redacted_bytes
    assert "u16le_café".encode("utf-16-le") not in red_multi.redacted_bytes
    assert "u16be_café".encode("utf-16-be") not in red_multi.redacted_bytes
    assert b"LONG_CUSTOM_CORE_" not in red_multi.redacted_bytes

    # 2. API check: >1,024B custom flag crossing hex slice boundary (PROBE_2A) & 1 MiB archive window (PROBE_2B)
    long_bytes = long_custom.encode("ascii")
    ch_id, f_long = _create_challenge_and_upload(
        cli, csrf, title="Audit02LongCustom", flag_regex=custom_rx, filename="long.bin", content=long_bytes
    )
    r_hex = cli.get(f"/api/v1/forensics/challenges/{ch_id}/files/{f_long}/hex?offset=0&limit=64").json()
    assert r_hex["redacted_spans_count"] == 1
    assert r_hex["lines"][0]["ascii"] == "*" * 16
    assert "LONG_CUSTOM_CORE" not in str(r_hex)

    # Crossing 1 MiB (1_048_576) window boundary inside an extracted ZIP child
    win_cross_payload = (b"X" * 1_047_520) + (b"MYCTF{WIN_SPLIT_SECRET_" + (b"B" * 1200) + b"}") + b"TAIL"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("cross_1mib.bin", win_cross_payload)
    _, f_zip = _create_challenge_and_upload(
        cli, csrf, title="Audit02Zip", flag_regex=custom_rx, filename="cross.zip", content=zbuf.getvalue()
    )
    # Upload into ch_id directly so custom_rx applies
    f_zip_in_ch = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("cross.zip", zbuf.getvalue(), "application/zip")},
        headers=hdr,
    ).json()["id"]
    ext_res = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{f_zip_in_ch}/archive",
        json={"mode": "extract"},
        headers=hdr,
    ).json()
    _ = f_zip
    assert ext_res["extracted_files"][0]["redacted_flag_spans"] == 1
    child_id = ext_res["extracted_files"][0]["challenge_file_id"]
    child_hex = cli.get(
        f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/hex?offset=1047520&limit=64"
    ).json()
    assert child_hex["lines"][0]["ascii"] == "*" * 16


def test_p6b_audit_03_pre_redaction_truncation_blocked_across_image_audio_and_pcap(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # 1. Image LSB max_output_bytes=74 cutoff (PROBE_3A) + PNG 4,096-char tEXt cutoff (PROBE_3B)
    rgb = np.zeros((24, 24, 3), dtype=np.uint8)
    lsb_payload = (b"A" * 50) + b"CTF{lsb_trunc_secret_123}"
    bits = np.unpackbits(np.frombuffer(lsb_payload, dtype=np.uint8))
    flat = rgb.reshape(-1)
    flat[: len(bits)] = bits

    pbuf = io.BytesIO()
    pinfo = PngImagePlugin.PngInfo()
    pinfo.add_text("Comment", ("P" * 4080) + "CTF{png_4096_cut_secret}")
    Image.fromarray(rgb, mode="RGB").save(pbuf, format="PNG", pnginfo=pinfo)

    ch_id, img_fid = _create_challenge_and_upload(
        cli, csrf, title="Audit03PreTrunc", filename="trunc.png", content=pbuf.getvalue()
    )
    r_lsb = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{img_fid}/image",
        json={"mode": "lsb_extract", "max_output_bytes": 74},
        headers=hdr,
    ).json()
    assert "lsb_trunc_secret_123" not in r_lsb["utf8_preview"]
    assert "CTF{lsb_" not in r_lsb["utf8_preview"]
    assert r_lsb["utf8_preview"].endswith("*" * 24)

    r_chunks = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{img_fid}/image",
        json={"mode": "png_chunks"},
        headers=hdr,
    ).json()
    t_entry = [c for c in r_chunks["chunks"] if c["type"] == "tEXt"][0]
    assert "png_4096_cut_secret" not in t_entry["text_value"]
    assert "CTF{png_" not in t_entry["text_value"]

    # 2. GIF 1,024-character comment boundary (PROBE_3C)
    gbuf = io.BytesIO()
    Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8)).save(
        gbuf, format="GIF", comment=(b"G" * 1010 + b"CTF{gif_1024_cut_secret}")
    )
    gif_fid = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("trunc.gif", gbuf.getvalue(), "image/gif")},
        headers=hdr,
    ).json()["id"]
    r_gif = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{gif_fid}/image",
        json={"mode": "gif_frames"},
        headers=hdr,
    ).json()
    assert "gif_1024_cut_secret" not in r_gif["frames"][0]["comment"]
    assert "CTF{gif_" not in r_gif["frames"][0]["comment"]

    # 3. WAV LIST/INFO tag straddling 64 KiB LIST chunk read cap
    w_samples = io.BytesIO()
    with wave.open(w_samples, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x00" * 64)
    base_wav = bytearray(w_samples.getvalue())
    pad_icmt = b"Z" * 65_500
    cut_inam = b"CTF{wav_64k_cut_secret_99}"
    info_body = (
        b"INFO"
        + b"ICRD"
        + struct.pack("<I", len(pad_icmt))
        + pad_icmt
        + b"ICMT"
        + struct.pack("<I", len(cut_inam))
        + cut_inam
    )
    list_chunk = b"LIST" + struct.pack("<I", len(info_body)) + info_body
    full_wav = bytes(base_wav[:4]) + struct.pack("<I", len(base_wav) - 8 + len(list_chunk)) + bytes(base_wav[8:]) + list_chunk
    wav_fid = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("info.wav", full_wav, "audio/wav")},
        headers=hdr,
    ).json()["id"]
    r_wav = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{wav_fid}/audio",
        json={"mode": "inspect"},
        headers=hdr,
    ).json()
    assert "wav_64k_cut_secret_99" not in str(r_wav["info_tags"])
    assert "CTF{wav_" not in str(r_wav["info_tags"])

    # 4. PCAP HTTP 512-char URI (PROBE_3D), DNS 512-char TXT, TLS 253-char SNI, & max_packets=1 stream (PROBE_3E)
    def _eth_ipv4(proto: int, trans: bytes) -> bytes:
        eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(trans), 1, 0, 64, proto, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        return eth + ip + trans

    http_p1 = _eth_ipv4(
        6,
        struct.pack("!HHIIBBHHH", 50000, 80, 1, 1, (5 << 4), 0x18, 4096, 0, 0)
        + b"GET /"
        + (b"Q" * 498)
        + b"CTF{http_uri_512_secret} HTTP/1.1\r\nHost: "
        + (b"h" * 245)
        + b"CTF{host_255_secret}\r\n\r\nCTF{tcp_seg1_secret_",
    )
    http_p2 = _eth_ipv4(
        6,
        struct.pack("!HHIIBBHHH", 50000, 80, 900, 1, (5 << 4), 0x18, 4096, 0, 0) + b"tail_part}",
    )
    # DNS TXT > 512 chars
    txt_chunks = b"\xff" + (b"T" * 255) + b"\xf5" + (b"T" * 245) + b"\x18CTF{dns_txt_512_secret}"
    dns_msg = (
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + b"\x04test\x03loc\x00"
        + struct.pack("!HH", 16, 1)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 16, 1, 60, len(txt_chunks))
        + txt_chunks
    )
    dns_pkt = _eth_ipv4(17, struct.pack("!HHHH", 53, 55555, 8 + len(dns_msg), 0) + dns_msg)

    # TLS ClientHello SNI crossing 253 chars
    sni_bytes = (b"s" * 242) + b"CTF{tls_sni_253_secret}"
    sni_ext_body = struct.pack("!HBH", 3 + len(sni_bytes), 0, len(sni_bytes)) + sni_bytes
    exts = struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body
    ch_body = b"\x03\x03" + (b"\x11" * 32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    tls_pkt = _eth_ipv4(6, struct.pack("!HHIIBBHHH", 50001, 443, 1, 1, (5 << 4), 0x18, 4096, 0, 0) + tls_rec)

    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for pk in (http_p1, http_p2, dns_pkt, tls_pkt):
        pcap += struct.pack("<IIII", 1700000000, 0, len(pk), len(pk)) + pk

    pcap_fid = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("trunc.pcap", pcap, "application/octet-stream")},
        headers=hdr,
    ).json()["id"]
    r_psum = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{pcap_fid}/pcap",
        json={"mode": "summary"},
        headers=hdr,
    ).json()
    sum_str = str(r_psum)
    assert "http_uri_512_secret" not in sum_str
    assert "host_255_secret" not in sum_str
    assert "dns_txt_512_secret" not in sum_str
    assert "tls_sni_253_secret" not in sum_str
    assert "CTF{http_uri" not in sum_str
    assert "CTF{dns_txt" not in sum_str
    assert "CTF{tls_sni" not in sum_str

    r_pstream1 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{pcap_fid}/pcap",
        json={"mode": "stream", "max_packets": 1, "stream_index": 0},
        headers=hdr,
    ).json()
    assert "tcp_seg1_secret" not in r_pstream1["ascii_preview"]
    assert "CTF{tcp_" not in r_pstream1["ascii_preview"]


def test_p6b_audit_06_no_path_or_exception_flag_leak_and_nostore_on_4xx(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # 1. Invalid image artifact containing a secret flag -> HTTP 400 with zero path/hash/flag leak + no-store
    bad_img_bytes = b"NOT_AN_IMAGE_CTF{exception_echo_secret_77}"
    ch_id, f_bad_img = _create_challenge_and_upload(
        cli, csrf, title="Audit06Errors", filename="fake.png", content=bad_img_bytes
    )
    r_img_err = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{f_bad_img}/image",
        json={"mode": "bit_plane"},
        headers=hdr,
    )
    assert r_img_err.status_code == 400
    assert r_img_err.headers.get("cache-control") == "no-store"
    err_msg = r_img_err.json()["error"]["message"]
    assert "/" not in err_msg
    assert str(app.state.settings.storage_dir) not in err_msg
    assert "blobs" not in err_msg
    assert "exception_echo_secret_77" not in err_msg

    # 2. Malformed ZIP and GZ containing a flag -> no path/flag leak + Cache-Control: no-store
    bad_zip_fid = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("corrupt.zip", b"PK\x03\x04CORRUPT_CTF{zip_err_secret}", "application/zip")},
        headers=hdr,
    ).json()["id"]
    r_zip_err = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{bad_zip_fid}/archive",
        json={"mode": "inspect"},
        headers=hdr,
    )
    assert r_zip_err.status_code == 400
    assert r_zip_err.headers.get("cache-control") == "no-store"
    assert "/" not in r_zip_err.json()["error"]["message"]
    assert "zip_err_secret" not in r_zip_err.json()["error"]["message"]

    # 3. 401, 403 (missing CSRF), 404, and 422 responses on /api/v1/forensics/* all carry Cache-Control: no-store
    with TestClient(app) as anon:
        r_401 = anon.get("/api/v1/forensics/catalog")
        assert r_401.status_code == 401
        assert r_401.headers.get("cache-control") == "no-store"

    r_403 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{f_bad_img}/strings",
        json={"min_len": 4},
    )
    assert r_403.status_code == 403
    assert r_403.headers.get("cache-control") == "no-store"

    r_422 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{f_bad_img}/strings",
        json={"min_len": 4, "injected": "CTF{validation_echo_secret}"},
        headers=hdr,
    )
    assert r_422.status_code == 422
    assert r_422.headers.get("cache-control") == "no-store"
    assert "validation_echo_secret" not in r_422.text


def test_p6b_audit_04_compressed_tar_bomb_ratio_total_bytes_and_deadline(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    import gzip
    import tarfile
    import unittest.mock
    from engines.forensics import archives as arch_mod
    from engines.forensics.archives import extract_forensics_archive, inspect_forensics_archive

    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # 1. Small compressed TAR with oversized highly-compressible first member (24 MiB zeros -> ~24 KB)
    #    followed by a second member ("after.txt"). Neither inspect nor extract may decompress all 24 MiB!
    raw_bomb_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_bomb_tar, mode="w") as tf:
        ti1 = tarfile.TarInfo("huge_zeros.bin")
        z_data = b"\x00" * (24 * 1024 * 1024)
        ti1.size = len(z_data)
        tf.addfile(ti1, io.BytesIO(z_data))
        ti2 = tarfile.TarInfo("after.txt")
        ti2.size = 5
        tf.addfile(ti2, io.BytesIO(b"hello"))
    comp_bomb_tgz = gzip.compress(raw_bomb_tar.getvalue(), compresslevel=9)
    bomb_path = tmp_path / "bomb.tar.gz"
    bomb_path.write_bytes(comp_bomb_tgz)

    # Track actual decompressed bytes inside _BoundedDecompressReader
    decompressed_seen: list[int] = []
    orig_init = arch_mod._BoundedDecompressReader.__init__

    def _spy_init(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        orig_init(self, *args, **kwargs)
        decompressed_seen.append(0)
        orig_read = self.read

        def _counted_read(sz: int = -1) -> bytes:
            data = orig_read(sz)
            decompressed_seen[-1] += len(data)
            return data

        self.read = _counted_read  # type: ignore[method-assign]

    with unittest.mock.patch.object(arch_mod._BoundedDecompressReader, "__init__", _spy_init):
        ins_res, _ = inspect_forensics_archive(bomb_path, "bomb.tar.gz")
        ext_res = extract_forensics_archive(bomb_path, "bomb.tar.gz")

    # Inspect halted immediately after member 1's header without decompressing 24 MiB!
    assert decompressed_seen[0] <= 65_536
    assert ins_res["truncated"] is True
    assert any("100:1" in w or "halted fail-closed" in w for w in ins_res["warnings"])

    # Extract halted fail-closed without decompressing 24 MiB and without extracting after.txt!
    assert decompressed_seen[1] <= 65_536
    assert ext_res.extracted == []
    assert any(
        s["reason"] in ("rejected_decompression_bomb_ratio", "rejected_entry_size_limit")
        for s in ext_res.skipped
    )

    # 2. Small (< 4,096 B) compressed archive exceeding true 100:1 ratio limit (PROBE_4B: ~393 B -> 300 KB)
    small_tar = io.BytesIO()
    with tarfile.open(fileobj=small_tar, mode="w") as tf:
        ti = tarfile.TarInfo("zeros300k.bin")
        ti.size = 300_000
        tf.addfile(ti, io.BytesIO(b"\x00" * 300_000))
    small_tgz = tmp_path / "small_ratio.tar.gz"
    small_tgz.write_bytes(gzip.compress(small_tar.getvalue(), compresslevel=9))
    ext_small = extract_forensics_archive(small_tgz, "small_ratio.tar.gz")
    assert ext_small.extracted == []
    assert any(s["reason"] == "rejected_decompression_bomb_ratio" for s in ext_small.skipped)

    # Also check single-stream .gz small ratio bomb (200 B -> 100 KB)
    small_gz = tmp_path / "small_bomb.bin.gz"
    small_gz.write_bytes(gzip.compress(b"\x00" * 100_000, compresslevel=9))
    ext_gz = extract_forensics_archive(small_gz, "small_bomb.bin.gz")
    assert ext_gz.extracted == []
    assert any(s["reason"] == "rejected_decompression_bomb_ratio" for s in ext_gz.skipped)

    # 3. Valid ordinary compressed TAR (.tar.gz) with two normal files still inspects & extracts cleanly
    valid_tar = io.BytesIO()
    with tarfile.open(fileobj=valid_tar, mode="w") as tf:
        for idx, body in enumerate((b"alpha note CTF{tar_valid_flag}", b"beta payload 12345")):
            m = tarfile.TarInfo(f"notes/file_{idx}.txt")
            m.size = len(body)
            tf.addfile(m, io.BytesIO(body))
    valid_tgz_bytes = gzip.compress(valid_tar.getvalue(), compresslevel=6)
    ch_id, valid_fid = _create_challenge_and_upload(
        cli, csrf, title="Audit04ValidTar", filename="valid.tar.gz", content=valid_tgz_bytes
    )
    r_ins = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{valid_fid}/archive",
        json={"mode": "inspect"},
        headers=hdr,
    )
    assert r_ins.status_code == 200
    assert r_ins.json()["total_entries"] == 2

    r_ext = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{valid_fid}/archive",
        json={"mode": "extract"},
        headers=hdr,
    )
    assert r_ext.status_code == 200
    assert len(r_ext.json()["extracted_files"]) == 2

    # 4. Aggregate decompressed-byte exhaustion & cooperative deadline exhaustion
    with unittest.mock.patch.object(arch_mod, "MAX_TOTAL_EXTRACT_BYTES", 1024):
        agg_tar = io.BytesIO()
        with tarfile.open(fileobj=agg_tar, mode="w") as tf:
            m = tarfile.TarInfo("two_kb.bin")
            m.size = 2048
            tf.addfile(m, io.BytesIO(b"A" * 2048))
        agg_path = tmp_path / "agg.tar"
        agg_path.write_bytes(agg_tar.getvalue())
        agg_out = extract_forensics_archive(agg_path, "agg.tar")
        assert agg_out.extracted == []
        assert any(s["reason"] == "rejected_total_size_limit" for s in agg_out.skipped)

    # Deadline exhaustion: expired budget aborts immediately
    orig_monotonic = arch_mod.time.monotonic
    calls = 0

    def _fast_expire() -> float:
        nonlocal calls
        calls += 1
        return orig_monotonic() + (100.0 if calls > 1 else 0.0)

    with unittest.mock.patch.object(arch_mod.time, "monotonic", side_effect=_fast_expire):
        dl_out = extract_forensics_archive(bomb_path, "bomb.tar.gz", budget_seconds=0.1)
    assert dl_out.budget_exhausted is True


def test_p6b_audit_05_multi_request_depth_limit_enforced_across_archive_and_carve(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    import uuid
    from app.db.models import ChallengeFile

    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # Create outer.zip -> inner.zip -> grandchild.txt
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as izf:
        izf.writestr("grandchild.txt", b"should never be promoted at depth 2")

    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w") as ozf:
        ozf.writestr("nested/inner.zip", inner_buf.getvalue())

    ch_id, outer_fid = _create_challenge_and_upload(
        cli, csrf, title="Audit05Depth1", filename="outer.zip", content=outer_buf.getvalue()
    )

    # 1. Depth 1 promotion from parent succeeds
    d1 = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{outer_fid}/archive",
        json={"mode": "extract"},
        headers=hdr,
    )
    assert d1.status_code == 200
    child_id = d1.json()["extracted_files"][0]["challenge_file_id"]

    # 2. Attempting archive extraction (depth 2) on the promoted child is rejected (HTTP 400)
    d2_arch = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/archive",
        json={"mode": "extract"},
        headers=hdr,
    )
    assert d2_arch.status_code == 400
    assert d2_arch.headers.get("cache-control") == "no-store"

    # 3. Attempting carve promotion (depth 2) on the promoted child is ALSO rejected (HTTP 400)
    d2_carve = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/carve",
        json={"mode": "extract_slice", "offset": 0, "length": 16, "promote_to_challenge_file": True},
        headers=hdr,
    )
    assert d2_carve.status_code == 400
    assert d2_carve.headers.get("cache-control") == "no-store"

    # 4. Read-only inspections of the promoted child remain allowed!
    assert cli.get(f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/overview?run_exiftool=false").status_code == 200
    assert cli.get(f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/hex?offset=0&limit=64").status_code == 200
    assert (
        cli.post(
            f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/archive",
            json={"mode": "inspect"},
            headers=hdr,
        ).status_code
        == 200
    )
    assert (
        cli.post(
            f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/carve",
            json={"mode": "extract_slice", "offset": 0, "length": 16, "promote_to_challenge_file": False},
            headers=hdr,
        ).status_code
        == 200
    )

    # 5. Also verify consistency if only parent_file_id is set (or only is_extracted_child is True)
    with app.state.session_factory() as db:
        cf_child = db.get(ChallengeFile, uuid.UUID(child_id))
        assert cf_child is not None
        cf_child.is_extracted_child = False  # parent_file_id alone must still block!
        db.commit()

    still_blocked = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{child_id}/archive",
        json={"mode": "extract"},
        headers=hdr,
    )
    assert still_blocked.status_code == 400

    with app.state.session_factory() as db:
        cf_child = db.get(ChallengeFile, uuid.UUID(child_id))
        assert cf_child is not None
        cf_child.is_extracted_child = True
        db.commit()

    # 6. Verify DB parent/child file count and relationships remain completely unchanged (still 2 files)
    files_after = cli.get(f"/api/v1/challenges/{ch_id}/files").json()["items"]
    assert len(files_after) == 2
    by_id = {f["id"]: f for f in files_after}
    assert by_id[outer_fid]["parent_file_id"] is None
    assert by_id[outer_fid]["is_extracted_child"] is False
    assert by_id[child_id]["parent_file_id"] == outer_fid
    assert by_id[child_id]["is_extracted_child"] is True


def test_p6b_audit_07_overview_contract_job_polling_and_frontend_isolation(
    member_client: tuple[TestClient, str],
) -> None:
    from pathlib import Path

    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # 1. Verify live /overview JSON contract matches ForensicsOverviewResponse (type_info, entropy, embedded)
    pbuf = io.BytesIO()
    Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8)).save(pbuf, format="PNG")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("note.txt", b"benign embedded zip")
    disguised_png = pbuf.getvalue() + zbuf.getvalue()

    ch_a, fid_a = _create_challenge_and_upload(
        cli,
        csrf,
        title="Audit07ChallengeA",
        filename="disguised.txt",
        content=disguised_png,
    )
    ch_b, fid_b = _create_challenge_and_upload(
        cli,
        csrf,
        title="Audit07ChallengeB",
        filename="other.bin",
        content=b"plainchallengeb",
    )

    ov = cli.get(
        f"/api/v1/forensics/challenges/{ch_a}/files/{fid_a}/overview?run_exiftool=false"
    ).json()

    assert set(ov["type_info"].keys()) == {
        "detected_kind",
        "libmagic_mime",
        "libmagic_description",
        "extension",
        "extension_mismatch",
        "mismatch_reason",
    }
    assert ov["type_info"]["detected_kind"] == "png"
    assert ov["type_info"]["extension_mismatch"] is True
    assert "does not match" in ov["type_info"]["mismatch_reason"]

    assert set(ov["entropy"].keys()) == {"overall", "high_entropy", "block_size", "blocks"}
    assert isinstance(ov["entropy"]["overall"], (int, float))
    assert isinstance(ov["entropy"]["high_entropy"], bool)
    assert isinstance(ov["entropy"]["blocks"], list) and len(ov["entropy"]["blocks"]) >= 1
    assert set(ov["entropy"]["blocks"][0].keys()) == {"index", "offset", "size", "entropy"}

    assert ov["embedded"]["trailing_data"] is not None
    assert ov["embedded"]["trailing_data"]["format"] == "png"
    assert len(ov["embedded"]["embedded_signatures"]) >= 1

    # 2. Verify cross-challenge Finding isolation on the API & exact bound file_id enforcement
    cross_fd = cli.post(
        f"/api/v1/challenges/{ch_b}/findings",
        json={
            "title": "Stale cross-challenge attempt",
            "category": "forensics",
            "severity": "info",
            "confidence": "confirmed",
            "content": "Should be rejected",
            "file_id": fid_a,
        },
        headers=hdr,
    )
    assert cross_fd.status_code == 400
    _ = fid_b

    # 3. Verify job submission, GET /api/v1/jobs/{id} polling contract, and cancel endpoint
    job_res = cli.post(
        f"/api/v1/challenges/{ch_a}/jobs",
        json={"tool_id": "strings", "file_id": fid_a, "params": {"min_len": 4}},
        headers=hdr,
    )
    if job_res.status_code == 201:
        job_id = job_res.json()["id"]
        polled = cli.get(f"/api/v1/jobs/{job_id}")
        assert polled.status_code == 200
        pj = polled.json()
        assert pj["id"] == job_id
        assert pj["challenge_id"] == ch_a
        assert pj["file_id"] == fid_a
        assert pj["status"] in {"queued", "running", "succeeded", "failed", "timed_out", "cancelled"}
        cancel_res = cli.post(f"/api/v1/jobs/{job_id}/cancel", headers=hdr)
        assert cancel_res.status_code in {200, 400, 409}

    # 4. Verify frontend types & ForensicsLabView source invariants (no stale fields, scoped isolation, bounded polling)
    repo_root = Path(__file__).resolve().parents[3]
    api_types_src = (repo_root / "frontend" / "src" / "types" / "api.ts").read_text(encoding="utf-8")
    view_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "ForensicsLabView.tsx"
    ).read_text(encoding="utf-8")

    for removed_prop in (
        "overall_entropy",
        "high_entropy_blocks",
        "block_profile",
        "mismatch_detail",
        "expected_extensions",
    ):
        assert removed_prop not in api_types_src
        assert removed_prop not in view_src

    assert "ScopedForensicsEvidence" in view_src
    assert "unwrapScopedEvidence(" in view_src
    assert "selectionEpochRef" in view_src
    assert "resetArtifactScopedState" in view_src
    assert "api.getJob(" in view_src
    assert "api.cancelJob(" in view_src
    assert "window.clearTimeout(" in view_src
    assert "MAX_JOB_POLL_ATTEMPTS" in view_src



# ---------------------------------------------------------------------------------------------------
# P6B-AUDIT-08: bounded child auto-analysis + PNG iCCP / chunk-limit fail-closed handling
# ---------------------------------------------------------------------------------------------------


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    import zlib

    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)


def _base_png_bytes() -> bytes:
    rgb = np.zeros((8, 8, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def _png_with_extra_chunks(extra: bytes) -> bytes:
    base = _base_png_bytes()
    assert base[-12:-8] == b"\x00\x00\x00\x00" and base[-8:-4] == b"IEND"
    return base[:-12] + extra + base[-12:]


def test_p6b_audit_08_png_iccp_chunk_limit_malformed_and_valid_png(tmp_path: Path) -> None:
    import zlib

    import pytest

    from engines.forensics.image_stego import (
        MAX_PNG_CHUNKS,
        _open_bounded_image,
        _strip_png_ancillary_metadata_bytes,
        run_image_forensics,
    )

    # 1. iCCP chunk + custom private ancillary chunk: stripped before Pillow decode, profile flag vaulted in png_chunks
    icc_data = b"CTF{iccp_profile_secret}\x00\x00" + zlib.compress(b"\x00" * (4 * 1024 * 1024))
    priv_chunk = _png_chunk(b"prIv", b"CTF{private_ancillary_secret}")
    iccp_png = tmp_path / "iccp.png"
    iccp_png.write_bytes(_png_with_extra_chunks(_png_chunk(b"iCCP", icc_data) + priv_chunk))
    stripped = _strip_png_ancillary_metadata_bytes(iccp_png)
    assert stripped is not None
    assert b"iCCP" not in stripped
    assert b"prIv" not in stripped
    assert b"iccp_profile_secret" not in stripped
    assert b"private_ancillary_secret" not in stripped
    with _open_bounded_image(iccp_png) as im:  # must decode without inflating the iCCP profile
        assert im.size == (8, 8)
        assert "icc_profile" not in im.info
    lsb_res, _ = run_image_forensics(iccp_png, mode="lsb_extract", channels="RGB", bit_plane=0)
    assert lsb_res["mode"] == "lsb_extract"
    iccp_chunks_res, iccp_cands = run_image_forensics(iccp_png, mode="png_chunks")
    assert "CTF{iccp_profile_secret}" in iccp_cands
    assert "iccp_profile_secret" not in str(iccp_chunks_res)

    # 2. Excessive chunks before IEND fail closed across all PNG decode/repair modes (no fallback to Image.open)
    many = b"".join(_png_chunk(b"tEXt", b"k%d\x00v" % i) for i in range(MAX_PNG_CHUNKS + 88))
    many_png = tmp_path / "many.png"
    many_png.write_bytes(_png_with_extra_chunks(many))
    with pytest.raises(ValueError, match="512-chunk"):
        _strip_png_ancillary_metadata_bytes(many_png)
    with pytest.raises(ValueError, match="512-chunk"):
        run_image_forensics(many_png, mode="lsb_extract", channels="RGB", bit_plane=0)
    with pytest.raises(ValueError, match="512-chunk"):
        run_image_forensics(many_png, mode="ihdr_repair")
    with pytest.raises(ValueError):
        _open_bounded_image(many_png)

    # 3. Malformed PNGs (truncated, garbage after signature, missing IEND) fail closed with static messages
    good = _base_png_bytes()
    for label, blob in (
        ("truncated", good[:60]),
        ("garbage", b"\x89PNG\r\n\x1a\n" + b"\xff" * 64),
        ("no_iend", good[:-12]),
        ("bad_len", good[:33] + struct.pack(">I", 0x7FFFFFF0) + b"IDAT" + b"x" * 32),
    ):
        p = tmp_path / f"{label}.png"
        p.write_bytes(blob)
        with pytest.raises(ValueError) as exc_info:
            _open_bounded_image(p)
        assert str(tmp_path) not in str(exc_info.value)

    # 4. Non-PNG inputs are not sanitized (None) and a valid ordinary PNG still works byte-for-byte
    non_png = tmp_path / "plain.bin"
    non_png.write_bytes(b"not a png at all, just bytes" * 4)
    assert _strip_png_ancillary_metadata_bytes(non_png) is None

    valid = tmp_path / "valid.png"
    valid_buf = io.BytesIO()
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "ordinary text chunk")
    Image.fromarray(np.full((16, 16, 3), 77, dtype=np.uint8), mode="RGB").save(valid_buf, format="PNG", pnginfo=meta)
    valid.write_bytes(valid_buf.getvalue())
    stripped_valid = _strip_png_ancillary_metadata_bytes(valid)
    assert stripped_valid is not None and b"tEXt" not in stripped_valid
    with Image.open(io.BytesIO(stripped_valid)) as im2:
        assert im2.size == (16, 16)
        assert np.array(im2.convert("RGB"))[0, 0].tolist() == [77, 77, 77]
    chunks_res, _ = run_image_forensics(valid, mode="png_chunks")
    assert chunks_res["chunk_count"] >= 3


def test_p6b_audit_08_png_chunk_limit_and_malformed_png_via_api_have_static_errors(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}
    many = b"".join(_png_chunk(b"tEXt", b"k%d\x00v" % i) for i in range(600))
    ch_id, fid = _create_challenge_and_upload(
        cli, csrf, title="Audit08PngChunks", filename="many.png", content=_png_with_extra_chunks(many)
    )
    r = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/image",
        json={"mode": "lsb_extract"},
        headers=hdr,
    )
    assert r.status_code == 400
    assert r.headers.get("cache-control") == "no-store"
    assert "/" not in r.text.replace("512-chunk safety limit", "")
    assert "512-chunk" in r.text


def test_p6b_audit_08_child_auto_analysis_aggregate_budget_and_deferred_children_remain_available(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    import unittest.mock

    from app.services import forensics as fsvc

    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    def _zip_of(n: int) -> bytes:
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w") as zf:
            for i in range(n):
                zf.writestr(f"child_{i:02d}.txt", f"distinct child body number {i} " * 8)
        return zb.getvalue()

    real_analyze = fsvc.analyze_file_blob

    def _run_extract(title: str, patches: dict[str, object], *, analyze_side_effect=None):  # type: ignore[no-untyped-def]
        ch_id, fid = _create_challenge_and_upload(cli, csrf, title=title, filename="kids.zip", content=_zip_of(12))
        calls: list[str] = []

        def _spy(*args, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(str(args[1]))
            if analyze_side_effect is not None:
                analyze_side_effect()
            return real_analyze(*args, **kwargs)

        with unittest.mock.patch.object(fsvc, "analyze_file_blob", _spy):
            ctxs = [unittest.mock.patch.object(fsvc, k, v) for k, v in patches.items()]
            for c in ctxs:
                c.start()
            try:
                resp = cli.post(
                    f"/api/v1/forensics/challenges/{ch_id}/files/{fid}/archive",
                    json={"mode": "extract", "max_files": 12},
                    headers=hdr,
                )
            finally:
                for c in ctxs:
                    c.stop()
        assert resp.status_code == 200, resp.text
        return ch_id, fid, resp.json(), calls

    # 1. Count budget: only 3 of 12 children analyzed eagerly; all 12 remain persisted with parent links
    ch_id, fid, body, calls = _run_extract("Audit08Count", {"CHILD_ANALYSIS_MAX_CHILDREN": 3})
    kids = body["extracted_files"]
    assert len(kids) == 12
    assert len(calls) == 3
    assert [k["auto_analyzed"] for k in kids].count(True) == 3
    files = cli.get(f"/api/v1/challenges/{ch_id}/files").json()["items"]
    assert len(files) == 13
    assert all(f["parent_file_id"] == fid for f in files if f["is_extracted_child"])

    analyzed = [k for k in kids if k["auto_analyzed"]]
    deferred = [k for k in kids if not k["auto_analyzed"]]
    assert cli.get(f"/api/v1/challenges/{ch_id}/files/{analyzed[0]['challenge_file_id']}/analysis").status_code == 200
    assert cli.get(f"/api/v1/challenges/{ch_id}/files/{deferred[0]['challenge_file_id']}/analysis").status_code == 404

    # 2. Deferred children are still analyzable on demand through the existing explicit endpoint
    on_demand = cli.post(
        f"/api/v1/challenges/{ch_id}/files/{deferred[0]['challenge_file_id']}/analyze", headers=hdr
    )
    assert on_demand.status_code == 201
    assert (
        cli.get(f"/api/v1/challenges/{ch_id}/files/{deferred[0]['challenge_file_id']}/analysis").status_code == 200
    )

    # 3. Aggregate-bytes budget stops eager analysis before the count budget does
    _, _, body_b, calls_b = _run_extract("Audit08Bytes", {"CHILD_ANALYSIS_MAX_AGGREGATE_BYTES": 500})
    assert len(body_b["extracted_files"]) == 12
    assert 0 < len(calls_b) < 8
    assert sum(k["size_bytes"] for k in body_b["extracted_files"] if k["auto_analyzed"]) <= 500

    # 4. Already-expired deadline: no analysis work is started at all, children still promoted
    _, _, body_c, calls_c = _run_extract("Audit08Expired", {"CHILD_ANALYSIS_BUDGET_SECONDS": 0.0})
    assert len(body_c["extracted_files"]) == 12
    assert calls_c == []
    assert not any(k["auto_analyzed"] for k in body_c["extracted_files"])

    # 5. Deadline expiring *during* the first child's analysis: no persistence and no further child analyzed
    import time as _time

    ch_d, _, body_d, calls_d = _run_extract(
        "Audit08MidExpiry",
        {"CHILD_ANALYSIS_BUDGET_SECONDS": 0.2},
        analyze_side_effect=lambda: _time.sleep(0.4),
    )
    assert len(body_d["extracted_files"]) == 12
    assert len(calls_d) == 1
    assert not any(k["auto_analyzed"] for k in body_d["extracted_files"])
    first_id = body_d["extracted_files"][0]["challenge_file_id"]
    assert cli.get(f"/api/v1/challenges/{ch_d}/files/{first_id}/analysis").status_code == 404
    _ = app


# ---------------------------------------------------------------------------------------------------
# P6B-AUDIT-09: IPv4/IPv6 fragment safety, TCP sequence/retransmit/overlap/gap reassembly, & summary scan
# ---------------------------------------------------------------------------------------------------


def _wrap_pcap(packets: list[bytes]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for idx, pkt in enumerate(packets, start=1):
        out.extend(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)))
        out.extend(pkt)
    return bytes(out)


def _wrap_pcapng(packets: list[bytes]) -> bytes:
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_len = 12 + len(shb_body)
    out = bytearray(struct.pack("<II", 0x0A0D0D0A, shb_len) + shb_body + struct.pack("<I", shb_len))

    idb_body = struct.pack("<HHI", 1, 0, 65535)
    idb_len = 12 + len(idb_body)
    out.extend(struct.pack("<II", 0x00000001, idb_len) + idb_body + struct.pack("<I", idb_len))

    for idx, pkt in enumerate(packets, start=1):
        pad = (4 - (len(pkt) % 4)) % 4
        epb_body = struct.pack("<IIIII", 0, 0, idx * 1000, len(pkt), len(pkt)) + pkt + (b"\x00" * pad)
        epb_len = 12 + len(epb_body)
        out.extend(struct.pack("<II", 0x00000006, epb_len) + epb_body + struct.pack("<I", epb_len))
    return bytes(out)


def _eth_ipv4_pkt(
    proto: int,
    trans: bytes,
    *,
    src: bytes = b"\x0a\x00\x00\x01",
    dst: bytes = b"\x0a\x00\x00\x02",
    frag_offset_bytes: int = 0,
    more_frags: bool = False,
) -> bytes:
    assert frag_offset_bytes % 8 == 0
    flags_frag = ((0x2000 if more_frags else 0) | ((frag_offset_bytes // 8) & 0x1FFF)) & 0xFFFF
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(trans), 0x1111, flags_frag, 64, proto, 0, src, dst)
    return eth + ip + trans


def _eth_ipv6_pkt(
    nxt_proto: int,
    trans: bytes,
    *,
    src: bytes = b"\x20\x01\x0d\xb8" + (b"\x00" * 11) + b"\x01",
    dst: bytes = b"\x20\x01\x0d\xb8" + (b"\x00" * 11) + b"\x02",
    with_frag_hdr: bool = False,
    frag_offset_bytes: int = 0,
    more_frags: bool = False,
) -> bytes:
    assert frag_offset_bytes % 8 == 0
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x86\xdd"
    if with_frag_hdr:
        frag_field = (frag_offset_bytes & 0xFFF8) | (1 if more_frags else 0)
        frag_hdr = struct.pack("!BBHI", nxt_proto, 0, frag_field, 0xABCDEF01)
        payload = frag_hdr + trans
        outer_nxt = 44
    else:
        payload = trans
        outer_nxt = nxt_proto
    ip6 = struct.pack("!IHBB16s16s", (6 << 28), len(payload), outer_nxt, 64, src, dst)
    return eth + ip6 + payload


def _tcp_seg(sport: int, dport: int, seq: int, payload: bytes, *, flags: int = 0x18) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, 1, (5 << 4), flags, 4096, 0, 0) + payload


def test_p6b_audit_09_ipv4_and_ipv6_fragments_never_parsed_as_transport_and_atomic_ipv6_works(
    tmp_path: Path,
) -> None:
    from engines.forensics.pcap import run_pcap_forensics

    # 1. IPv4 non-initial fragment (offset=16) whose raw bytes mimic a TCP port-80 HTTP request:
    #    must NEVER create a TCP flow or HTTP event!
    fake_tcp_http = _tcp_seg(41000, 80, 1, b"GET /spoofed HTTP/1.1\r\nHost: evil\r\n\r\n")
    v4_non_init = _eth_ipv4_pkt(6, fake_tcp_http, frag_offset_bytes=16, more_frags=False)

    # IPv4 initial fragment (offset=0, MF=1) ending with an incomplete flag prefix, followed by another
    # unfragmented packet that starts with a closing suffix: must NOT fabricate a combined flag across fragment cut!
    v4_first_frag = _eth_ipv4_pkt(
        6,
        _tcp_seg(42000, 8080, 100, b"HEAD_CTF{frag1_cut_"),
        frag_offset_bytes=0,
        more_frags=True,
    )
    v4_later_pkt = _eth_ipv4_pkt(
        6,
        _tcp_seg(42000, 8080, 119, b"should_not_join}"),
        frag_offset_bytes=0,
        more_frags=False,
    )

    # 2. IPv6 non-initial fragment (Next Header 44, offset=8) whose raw bytes mimic UDP DNS on port 53:
    #    must NEVER create a UDP flow or DNS event!
    fake_dns = (
        struct.pack("!HHHH", 53535, 53, 32, 0)
        + struct.pack("!HHHHHH", 0x2222, 0x0100, 1, 0, 0, 0)
        + b"\x05spoof\x03loc\x00"
        + struct.pack("!HH", 1, 1)
    )
    v6_non_init = _eth_ipv6_pkt(17, fake_dns, with_frag_hdr=True, frag_offset_bytes=8, more_frags=False)

    # 3. IPv6 atomic fragment (Next Header 44, offset=0, M=0): parsed normally as TCP!
    v6_atomic = _eth_ipv6_pkt(
        6,
        _tcp_seg(51000, 9000, 500, b"ATOMIC_OK:CTF{ipv6_atomic_secret}:DONE"),
        with_frag_hdr=True,
        frag_offset_bytes=0,
        more_frags=False,
    )

    cap = tmp_path / "frags.pcap"
    cap.write_bytes(_wrap_pcap([v4_non_init, v4_first_frag, v4_later_pkt, v6_non_init, v6_atomic]))

    summary, cands = run_pcap_forensics(cap, mode="summary")
    assert summary["protocol_counts"]["IP_FRAGMENT"] == 2
    assert "HTTP" not in summary["protocol_counts"]
    assert "DNS" not in summary["protocol_counts"]
    assert summary["http_events"] == []
    assert summary["dns_events"] == []
    # Only the 2 legitimate TCP flows exist (42000->8080 and 51000->9000); fake 41000->80 and UDP 53 absent
    assert len(summary["streams"]) == 2
    assert "CTF{ipv6_atomic_secret}" in cands
    assert not any("frag1_cut" in c for c in cands)

    # First-fragment stream was cut -> incomplete prefix & post-cut suffix both scrubbed fail-closed
    st0, _ = run_pcap_forensics(cap, mode="stream", stream_index=0)
    assert st0["sequence_gap_detected"] is True
    assert "frag1_cut" not in st0["ascii_preview"]
    assert "should_not_join" not in st0["ascii_preview"]

    st1, _ = run_pcap_forensics(cap, mode="stream", stream_index=1)
    assert st1["sequence_gap_detected"] is False
    assert "ipv6_atomic_secret" not in st1["ascii_preview"]
    assert "ATOMIC_OK:" in st1["ascii_preview"]


def test_p6b_audit_09_tcp_out_of_order_retransmit_overlap_gaps_wraparound_and_summary_scan(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    import unittest.mock
    from engines.forensics import pcap as pcap_mod
    from engines.forensics.pcap import run_pcap_forensics

    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # --- Flow 0: Out-of-order + full & partial identical retransmissions + 32-bit sequence wraparound ---
    # Sequence wraps right across 0xFFFFFFFA -> 0x00000000 -> 0x0000000C!
    # True message (22 bytes starting at 0xFFFFFFFA): b"PRE:CTF{wrap_ooo_flag}"
    #   seg_a: seq=0xFFFFFFFA (6 bytes: b"PRE:CT")
    #   seg_b: seq=0x00000000 (8 bytes: b"F{wrap_o")
    #   seg_c: seq=0x00000008 (8 bytes: b"oo_flag}")
    #   dup_b: full retransmit of seg_b
    #   ov_bc: partial identical overlap seq=0x00000004 (12 bytes: b"ap_ooo_flag}")
    # Arrival order intentionally scrambled: seg_c, seg_a, dup_b, seg_b, ov_bc
    f0_pkts = [
        _eth_ipv4_pkt(6, _tcp_seg(30001, 7001, 0x00000008, b"oo_flag}")),
        _eth_ipv4_pkt(6, _tcp_seg(30001, 7001, 0xFFFFFFFA, b"PRE:CT")),
        _eth_ipv4_pkt(6, _tcp_seg(30001, 7001, 0x00000000, b"F{wrap_o")),
        _eth_ipv4_pkt(6, _tcp_seg(30001, 7001, 0x00000000, b"F{wrap_o")),  # full retransmit
        _eth_ipv4_pkt(6, _tcp_seg(30001, 7001, 0x00000004, b"ap_ooo_flag}")),  # identical partial overlap
    ]

    # --- Flow 1: Missing TCP sequence range separating flag halves + valid complete flag AFTER the gap ---
    # SYN at seq=999 -> ISN+1 = 1000
    # seg1: seq=1000..1011 (b"CTF{gap_ha")
    # [MISSING RANGE 1011..1020!]
    # seg2: seq=1020..1049 (b"lf_secret} OK CTF{after_gap1}")
    # Must NOT fabricate CTF{gap_half_secret}, MUST scrub both "CTF{gap_ha" and "lf_secret}",
    # and MUST still detect & vault "CTF{after_gap1}"!
    f1_pkts = [
        _eth_ipv4_pkt(6, _tcp_seg(30002, 7002, 999, b"", flags=0x02)),
        _eth_ipv4_pkt(6, _tcp_seg(30002, 7002, 1000, b"CTF{gap_ha")),
        _eth_ipv4_pkt(6, _tcp_seg(30002, 7002, 1020, b"lf_secret} OK CTF{after_gap1}")),
    ]

    # --- Flow 2: Conflicting overlapping TCP segments (ambiguous bytes in overlap) ---
    # seg1: seq=5000..5010 (b"CTF{real1_")
    # seg2: seq=5004..5016 (b"FAKE2_99999}") -> conflicts on 5004..5010 ('real1_' != 'FAKE2_')
    # Deterministic first-arrival split: overlap_conflicts == 1, neither CTF{real1_99999} nor CTF{FAKE2_99999}
    # is fabricated, and partial fragments are scrubbed in preview!
    f2_pkts = [
        _eth_ipv4_pkt(6, _tcp_seg(30003, 7003, 5000, b"CTF{real1_")),
        _eth_ipv4_pkt(6, _tcp_seg(30003, 7003, 5004, b"FAKE2_99999}")),
    ]

    # --- Flow 3: Post-SYN initial range missing (SYN at seq=99 -> ISN+1=100, first data arrives at seq=112) ---
    f3_pkts = [
        _eth_ipv4_pkt(6, _tcp_seg(30004, 7004, 99, b"", flags=0x02)),
        _eth_ipv4_pkt(6, _tcp_seg(30004, 7004, 112, b"orphan_after_syn_loss} CLEAN_TAIL")),
    ]

    # Test both PCAPNG container AND FastAPI endpoint summary/stream modes
    pcapng_bytes = _wrap_pcapng(f0_pkts + f1_pkts + f2_pkts + f3_pkts)
    ng_path = tmp_path / "tcp_cases.pcapng"
    ng_path.write_bytes(pcapng_bytes)

    sum_res, sum_cands = run_pcap_forensics(ng_path, mode="summary")
    assert sum_res["container"] == "pcapng"
    # Summary mode detects split flag from Flow 0 and post-gap complete flag from Flow 1,
    # while NEVER fabricating gap-split or conflict-split flags!
    assert "CTF{wrap_ooo_flag}" in sum_cands
    assert "CTF{after_gap1}" in sum_cands
    assert not any("gap_ha" in c or "lf_secret" in c for c in sum_cands)
    assert not any("real1_" in c or "FAKE2_" in c or "99999" in c for c in sum_cands)
    assert sum_res["streams"][0]["sequence_gap"] is False
    assert sum_res["streams"][1]["sequence_gap"] is True
    assert sum_res["streams"][2]["sequence_gap"] is True
    assert sum_res["streams"][3]["sequence_gap"] is True

    # Verify Flow 0 stream: exact deduplicated assembly (22 bytes: "PRE:" + 18 '*'), zero duplicate bytes
    s0, s0_cands = run_pcap_forensics(ng_path, mode="stream", stream_index=0)
    assert s0["sequence_gap_detected"] is False
    assert s0["overlap_conflicts"] == 0
    assert s0["reassembled_bytes"] == 22
    assert s0["ascii_preview"] == "PRE:" + ("*" * 18)
    assert "CTF{wrap_ooo_flag}" in s0_cands

    # Verify Flow 1 stream: gap detected, both halves of gap-split flag scrubbed, "OK" intact, after_gap1 scrubbed
    s1, s1_cands = run_pcap_forensics(ng_path, mode="stream", stream_index=1)
    assert s1["sequence_gap_detected"] is True
    assert "[tcp sequence gap]" in s1["ascii_preview"]
    assert "gap_ha" not in s1["ascii_preview"]
    assert "lf_secret" not in s1["ascii_preview"]
    assert "after_gap1" not in s1["ascii_preview"]
    assert " OK " in s1["ascii_preview"]
    assert "CTF{after_gap1}" in s1_cands

    # Verify Flow 2 stream: overlap conflict detected and partial pieces scrubbed
    s2, s2_cands = run_pcap_forensics(ng_path, mode="stream", stream_index=2)
    assert s2["sequence_gap_detected"] is True
    assert s2["overlap_conflicts"] == 1
    assert "real1_" not in s2["ascii_preview"]
    assert "99999" not in s2["ascii_preview"]
    assert s2_cands == []

    # Verify Flow 3 stream: post-SYN initial gap detected and orphaned suffix scrubbed while CLEAN_TAIL remains
    s3, s3_cands = run_pcap_forensics(ng_path, mode="stream", stream_index=3)
    assert s3["sequence_gap_detected"] is True
    assert "orphan_after_syn_loss" not in s3["ascii_preview"]
    assert "CLEAN_TAIL" in s3["ascii_preview"]
    assert s3_cands == []

    # Verify via HTTP API that summary mode vaults split TCP flag into challenge flags!
    ch_id, pcap_fid = _create_challenge_and_upload(
        cli, csrf, title="Audit09SummaryVault", filename="tcp_cases.pcapng", content=pcapng_bytes
    )
    api_sum = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{pcap_fid}/pcap",
        json={"mode": "summary"},
        headers=hdr,
    )
    assert api_sum.status_code == 200
    assert api_sum.json()["masked_flags"] == ["CTF{***REDACTED***}"]
    flags_list = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags_list) == 2
    revealed = {
        cli.get(f"/api/v1/challenges/{ch_id}/flags/{fl['id']}/reveal").json()["value"]
        for fl in flags_list
    }
    assert revealed == {"CTF{wrap_ooo_flag}", "CTF{after_gap1}"}

    # --- Verify existing packet, stream-count, and reassembly byte limits remain enforced ---
    many_flows_pkts = [
        _eth_ipv4_pkt(6, _tcp_seg(20000 + i, 80, 1, b"hello_flow"))
        for i in range(12)
    ]
    lim_path = tmp_path / "limits.pcap"
    lim_path.write_bytes(_wrap_pcap(many_flows_pkts))

    with (
        unittest.mock.patch.object(pcap_mod, "MAX_STREAMS", 4),
        unittest.mock.patch.object(pcap_mod, "MAX_TOTAL_REASSEMBLED_BYTES", 25),
    ):
        lim_sum, _ = run_pcap_forensics(lim_path, mode="summary", max_packets=7)
        assert lim_sum["packets_scanned"] == 7
        assert lim_sum["truncated_capture"] is True
        assert len(lim_sum["streams"]) == 4
        # Flows 0, 1 got 10 bytes each (20 B), Flow 2 got 5 bytes (capped at 25 B -> truncated=True), Flow 3 got 0 B
        assert lim_sum["streams"][2]["truncated"] is True
        assert lim_sum["streams"][3]["truncated"] is True
