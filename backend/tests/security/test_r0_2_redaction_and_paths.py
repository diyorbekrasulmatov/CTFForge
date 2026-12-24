"""Phase 8 R0.2 regression tests:
- QA-H-02: binwalk3 & job host workdir path scrubbing (stdout/stderr/SSE/JobArtifact/failed/split chunks)
- QA-B-02: Dashboard recent_challenges[].title default & custom flag redaction
- QA-C-02: Challenge creation AuditLog & TimelineEvent immediate custom-regex redaction
- QA-EF-01: Retroactive Finding & Note scrubbing on partial PATCH + GET response serialization
- QA-D-06: Artifact filename redaction (brace & non-brace custom + default) & .id.desc() tie-breakers
- H11-NEW-04: Suspicious Pillow & nested metadata key redaction (without altering H11-NEW-03 limits)
"""

from __future__ import annotations

import io
import json
import struct
import uuid
import zipfile
import zlib
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AnalysisRun, AuditLog, Challenge, ChallengeFile, Finding, Job, Note, TimelineEvent
from engines.file_analyzer.analyzer import _redact_untrusted_structure, extract_metadata
from engines.flags import compile_safe_flag_regex, extract_custom_literal_prefixes
from runner.executor import ExecutionResult, sanitize_job_workdir_paths


def _make_png(text_chunks: list[tuple[str, str]], *, append_zip: bool = False) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" + b"\x11\x22\x33" * 2 + b"\x00" + b"\x44\x55\x66" * 2)
    parts = [sig, _chunk(b"IHDR", ihdr)]
    for k, v in text_chunks:
        parts.append(_chunk(b"tEXt", k.encode("latin-1") + b"\x00" + v.encode("latin-1")))
    parts.append(_chunk(b"IDAT", idat))
    parts.append(_chunk(b"IEND", b""))
    raw = b"".join(parts)
    if append_zip:
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("inner.txt", "zip payload CTF{BW_INNER_FLAG_901} R7X{BW_CUST_901}\n")
        raw += zbuf.getvalue()
    return raw


def test_r02_qa_h_02_binwalk_and_job_host_workdir_scrubbing(
    member_client: tuple[TestClient, str],
    monkeypatch,
) -> None:
    """QA-H-02: Host workdir/job_<hex> paths are scrubbed from stdout/stderr/SSE/JobArtifact."""
    cli, csrf = member_client
    headers = {"X-CSRF-Token": csrf}
    workdir_str = str(cli.app.state.settings.workdir_dir)  # type: ignore[union-attr]
    storage_str = str(cli.app.state.settings.storage_dir)  # type: ignore[union-attr]

    # 1. Direct helper sanity: exact host paths & escaped forms become [WORKDIR], user text preserved
    fake_job = cli.app.state.settings.workdir_dir / f"job_{'a' * 32}"  # type: ignore[union-attr]
    sample_line = (
        f"DECIMAL       HEXADECIMAL     DESCRIPTION\n"
        f"{fake_job}/target_artifact: 0x0 PNG image\n"
        f"escaped: {str(fake_job).replace('/', '\\/')}\\/target_artifact\n"
        f"storage: {storage_str}/ab/deadbeef\n"
        f"user_note: keep /usr/local/example unchanged\n"
    )
    scrubbed = sanitize_job_workdir_paths(
        sample_line,
        job_dir=fake_job,
        workdir_base=cli.app.state.settings.workdir_dir,  # type: ignore[union-attr]
        storage_dir=cli.app.state.settings.storage_dir,  # type: ignore[union-attr]
    )
    assert workdir_str not in scrubbed
    assert "a" * 32 not in scrubbed
    assert storage_str not in scrubbed
    assert "[WORKDIR]/target_artifact: 0x0 PNG image" in scrubbed
    assert "keep /usr/local/example unchanged" in scrubbed

    ch = cli.post(
        "/api/v1/challenges",
        json={"title": "R02 Binwalk Scrub", "category": "forensics", "flag_format_regex": r"R7X\{[A-Z0-9_]+\}"},
        headers=headers,
    ).json()
    cid = ch["id"]

    # 2. Real binwalk matching-signature job (PNG + appended ZIP)
    polyglot = _make_png([("Comment", "hello")], append_zip=True)
    up_match = cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("poly.png", polyglot, "image/png")},
        headers=headers,
    )
    assert up_match.status_code == 201
    fid_match = up_match.json()["id"]

    j_match = cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "binwalk", "file_id": fid_match, "params": {}},
        headers=headers,
    )
    assert j_match.status_code == 201, j_match.text
    jm = j_match.json()
    assert jm["status"] == "succeeded"
    assert workdir_str not in jm["stdout_preview"]
    assert workdir_str not in jm["stderr_preview"]
    assert workdir_str not in jm["equivalent_cli"]
    assert "job_" not in jm["stdout_preview"]
    assert "PNG" in jm["stdout_preview"] or "Zip" in jm["stdout_preview"]

    # SSE /stream replay & JobArtifact download must also contain zero host workdir paths
    sse_resp = cli.get(f"/api/v1/jobs/{jm['id']}/stream")
    assert sse_resp.status_code == 200
    assert workdir_str not in sse_resp.text
    assert "job_" not in sse_resp.text

    jm_detail = cli.get(f"/api/v1/jobs/{jm['id']}").json()
    assert len(jm_detail["artifacts"]) >= 1
    for art in jm_detail["artifacts"]:
        dl = cli.get(f"/api/v1/jobs/{jm['id']}/artifacts/{art['id']}/download")
        assert dl.status_code == 200
        assert workdir_str not in dl.text
        assert storage_str not in dl.text
        assert "job_" not in dl.text

    # 3. Zero-match binwalk job & ordinary 'file'/'strings' tools still work cleanly
    up_plain = cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("plain.txt", b"plain ascii text CTF{STR_DEF_902} R7X{STR_CUST_902}\n")},
        headers=headers,
    )
    assert up_plain.status_code == 201
    fid_plain = up_plain.json()["id"]
    j_zero = cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "binwalk", "file_id": fid_plain, "params": {}},
        headers=headers,
    )
    assert j_zero.status_code == 201
    assert workdir_str not in j_zero.json()["stdout_preview"]
    assert workdir_str not in j_zero.json()["stderr_preview"]

    j_str = cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "strings", "file_id": fid_plain, "params": {"min_len": 4}},
        headers=headers,
    )
    assert j_str.status_code == 201
    assert "STR_DEF_902" not in j_str.json()["stdout_preview"]
    assert "STR_CUST_902" not in j_str.json()["stdout_preview"]
    assert "plain ascii text" in j_str.json()["stdout_preview"]

    # 4. Simulated failed job + chunk-split host path in stderr/stdout
    from app.jobs import backend as jobs_backend_mod

    def _fake_failed_run(**kwargs):
        cb = kwargs.get("on_output_chunk")
        leak_dir = f"{workdir_str}/job_{'b' * 32}"
        if cb is not None:
            # Deliberately split path across two chunks
            cb("stderr", f"Error scanning {leak_dir[:len(leak_dir)//2]}")
            cb("stderr", f"{leak_dir[len(leak_dir)//2:]}/target_artifact R7X{{ERR_FLAG_903}}\n")
        return ExecutionResult(
            status="failed",
            exit_code=2,
            stdout="",
            stderr=f"Error scanning {leak_dir}/target_artifact R7X{{ERR_FLAG_903}}\n",
            is_truncated=False,
            error_message=f"Failed at {leak_dir}/target_artifact",
        )

    monkeypatch.setattr(jobs_backend_mod, "run_tool_job", _fake_failed_run)
    j_fail = cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "binwalk", "file_id": fid_plain, "params": {}},
        headers=headers,
    )
    assert j_fail.status_code == 201
    jf = j_fail.json()
    assert jf["status"] == "failed"
    assert workdir_str not in jf["stderr_preview"]
    assert "b" * 32 not in jf["stderr_preview"]
    assert "ERR_FLAG_903" not in jf["stderr_preview"]
    assert "[WORKDIR]/target_artifact" in jf["stderr_preview"]
    assert workdir_str not in (jf["error_message"] or "")
    jf_detail = cli.get(f"/api/v1/jobs/{jf['id']}").json()
    for art in jf_detail["artifacts"]:
        dl = cli.get(f"/api/v1/jobs/{jf['id']}/artifacts/{art['id']}/download")
        assert workdir_str not in dl.text
        assert "ERR_FLAG_903" not in dl.text


def test_r02_qa_b_02_and_qa_c_02_dashboard_and_creation_audit_redaction(
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """QA-B-02 & QA-C-02: Dashboard titles & initial challenge.created AuditLog redact default/custom flags."""
    a_cli, a_csrf = admin_client
    m_cli, m_csrf = member_client
    mh = {"X-CSRF-Token": m_csrf}

    # 1. Challenge with default flag in title
    r_def = m_cli.post(
        "/api/v1/challenges",
        json={"title": "Case CTF{DASH_DEF_4411} Alpha", "category": "misc"},
        headers=mh,
    )
    assert r_def.status_code == 201
    cid_def = r_def.json()["id"]

    # 2. Challenge with brand-new custom flag_format_regex AND matching flag in title
    r_cust = m_cli.post(
        "/api/v1/challenges",
        json={
            "title": "Case R7X{AUDIT_CREATE_7711} Beta",
            "category": "forensics",
            "flag_format_regex": r"R7X\{[A-Z0-9_]+\}",
        },
        headers=mh,
    )
    assert r_cust.status_code == 201
    cid_cust = r_cust.json()["id"]

    # 3. Clean challenge without flags
    r_clean = m_cli.post(
        "/api/v1/challenges",
        json={"title": "Ordinary Clean Challenge", "category": "crypto"},
        headers=mh,
    )
    assert r_clean.status_code == 201

    # 4. Invalid regex rejected before challenge/audit committed
    r_bad_rx = m_cli.post(
        "/api/v1/challenges",
        json={"title": "BadRx", "category": "misc", "flag_format_regex": "[unclosed"},
        headers=mh,
    )
    assert r_bad_rx.status_code == 400

    # Verify QA-B-02 on BOTH member & admin dashboards
    for cli_dash in (m_cli, a_cli):
        dash = cli_dash.get("/api/v1/dashboard/summary")
        assert dash.status_code == 200
        titles = {c["id"]: c["title"] for c in dash.json()["recent_challenges"]}
        assert "DASH_DEF_4411" not in titles[cid_def]
        assert "CTF{***REDACTED***}" in titles[cid_def]
        assert "AUDIT_CREATE_7711" not in titles[cid_cust]
        assert "R7X{***REDACTED***}" in titles[cid_cust]
        assert "Ordinary Clean Challenge" in titles.values()

    # Verify stored DB title remains unchanged by Dashboard read
    with m_cli.app.state.session_factory() as db:  # type: ignore[union-attr]
        ch_row = db.get(Challenge, uuid.UUID(cid_cust))
        assert ch_row is not None
        assert "AUDIT_CREATE_7711" in ch_row.title

        # Verify QA-C-02: BOTH AuditLog and TimelineEvent redacted the brand-new custom flag immediately!
        audit_row = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "challenge.created",
                AuditLog.target_id == cid_cust,
            )
        )
        assert audit_row is not None
        audit_dump = json.dumps(audit_row.metadata_json)
        assert "AUDIT_CREATE_7711" not in audit_dump
        assert "Beta" in audit_dump

        tl_row = db.scalar(
            select(TimelineEvent).where(
                TimelineEvent.challenge_id == uuid.UUID(cid_cust),
                TimelineEvent.event_type == "challenge.created",
            )
        )
        assert tl_row is not None
        assert "AUDIT_CREATE_7711" not in tl_row.summary


def test_r02_qa_ef_01_retroactive_finding_and_note_scrubbing(
    member_client: tuple[TestClient, str],
) -> None:
    """QA-EF-01: Legacy Finding/Note custom flags are scrubbed on GET and on partial/full PATCH."""
    cli, csrf = member_client
    headers = {"X-CSRF-Token": csrf}

    # 1. Create challenge WITHOUT custom regex yet
    cid = cli.post(
        "/api/v1/challenges",
        json={"title": "Legacy EF Ch", "category": "forensics"},
        headers=headers,
    ).json()["id"]

    # 2. Create Finding and Note containing a future custom flag marker
    f_resp = cli.post(
        f"/api/v1/challenges/{cid}/findings",
        json={
            "title": "Finding R7X{LEGACY_TITLE_8821}",
            "category": "forensics",
            "severity": "medium",
            "content": "Found marker R7X{LEGACY_BODY_8821} in **bold** markdown.",
            "evidence_json": {
                "R7X{LEGACY_KEY_8821}": "nested R7X{LEGACY_VAL_8821}",
                "plain_key": "keep_me_intact",
            },
        },
        headers=headers,
    )
    assert f_resp.status_code == 201
    fid = f_resp.json()["id"]

    n_resp = cli.post(
        f"/api/v1/challenges/{cid}/notes",
        json={
            "title": "Note R7X{LEGACY_NTITLE_8822}",
            "content_markdown": "# Heading\n- Marker: R7X{LEGACY_NBODY_8822}\n- Keep normal {braces}",
            "pinned": False,
        },
        headers=headers,
    )
    assert n_resp.status_code == 201
    nid = n_resp.json()["id"]

    # 3. Now set custom flag_format_regex on the challenge
    upd_ch = cli.patch(
        f"/api/v1/challenges/{cid}",
        json={"flag_format_regex": r"R7X\{[A-Z0-9_]+\}"},
        headers=headers,
    )
    assert upd_ch.status_code == 200

    # 4. GET existing Finding & Note BEFORE any edit -> already redacted at response time!
    get_f = cli.get(f"/api/v1/challenges/{cid}/findings").json()["items"][0]
    assert "LEGACY_TITLE_8821" not in get_f["title"]
    assert "LEGACY_BODY_8821" not in get_f["content"]
    assert "**bold**" in get_f["content"]
    ev_dump = json.dumps(get_f["evidence_json"])
    assert "LEGACY_KEY_8821" not in ev_dump
    assert "LEGACY_VAL_8821" not in ev_dump
    assert "keep_me_intact" in ev_dump

    get_n = cli.get(f"/api/v1/challenges/{cid}/notes").json()["items"][0]
    assert "LEGACY_NTITLE_8822" not in get_n["title"]
    assert "LEGACY_NBODY_8822" not in get_n["content_markdown"]
    assert "# Heading" in get_n["content_markdown"]
    assert "{braces}" in get_n["content_markdown"]

    # Dashboard recent_findings must also redact legacy finding title
    dash = cli.get("/api/v1/dashboard/summary").json()
    assert "LEGACY_TITLE_8821" not in json.dumps(dash["recent_findings"])

    # 5. Partial PATCH Finding (severity ONLY) & Note (pinned ONLY) -> re-scrubs omitted DB fields!
    pf = cli.patch(
        f"/api/v1/challenges/{cid}/findings/{fid}",
        json={"severity": "high"},
        headers=headers,
    )
    assert pf.status_code == 200
    assert "LEGACY_BODY_8821" not in pf.json()["content"]
    assert "LEGACY_VAL_8821" not in json.dumps(pf.json()["evidence_json"])

    pn = cli.patch(
        f"/api/v1/challenges/{cid}/notes/{nid}",
        json={"pinned": True},
        headers=headers,
    )
    assert pn.status_code == 200
    assert "LEGACY_NBODY_8822" not in pn.json()["content_markdown"]

    # Confirm persisted DB rows were retroactively scrubbed on partial PATCH
    with cli.app.state.session_factory() as db:  # type: ignore[union-attr]
        fd_row = db.get(Finding, uuid.UUID(fid))
        assert fd_row is not None
        assert "LEGACY_TITLE_8821" not in fd_row.title
        assert "LEGACY_BODY_8821" not in fd_row.content
        assert "LEGACY_KEY_8821" not in json.dumps(fd_row.evidence_json)
        assert "LEGACY_VAL_8821" not in json.dumps(fd_row.evidence_json)

        n_row = db.get(Note, uuid.UUID(nid))
        assert n_row is not None
        assert "LEGACY_NTITLE_8822" not in n_row.title
        assert "LEGACY_NBODY_8822" not in n_row.content_markdown


def test_r02_qa_d_06_filename_redaction_and_tie_breakers(
    member_client: tuple[TestClient, str],
) -> None:
    """QA-D-06: Default, brace-custom, and non-brace-custom flags redacted in filenames & Content-Disposition."""
    cli, csrf = member_client
    headers = {"X-CSRF-Token": csrf}

    # 1. Challenge with brace custom regex R7X{...}
    cid_b = cli.post(
        "/api/v1/challenges",
        json={"title": "Brace Fname", "category": "misc", "flag_format_regex": r"R7X\{[A-Z0-9_]+\}"},
        headers=headers,
    ).json()["id"]

    raw_bytes = b"\x00\x01\x02EXACT_BINARY_PAYLOAD_R7X{KEEP_RAW_BYTES}\xfe\xff"
    up_b = cli.post(
        f"/api/v1/challenges/{cid_b}/files",
        files={"file": ("cap_R7X{ARTIFACT_FILENAME_SECRET_4612}_CTF{DEF_4612}.bin", raw_bytes)},
        headers=headers,
    )
    assert up_b.status_code == 201
    fb = up_b.json()
    assert "ARTIFACT_FILENAME_SECRET_4612" not in fb["original_filename"]
    assert "DEF_4612" not in fb["original_filename"]

    list_b = cli.get(f"/api/v1/challenges/{cid_b}/files").json()["items"]
    assert "ARTIFACT_FILENAME_SECRET_4612" not in json.dumps(list_b)

    dl_b = cli.get(f"/api/v1/challenges/{cid_b}/files/{fb['id']}/download")
    assert dl_b.status_code == 200
    assert dl_b.content == raw_bytes  # Binary file contents strictly untouched!
    assert "ARTIFACT_FILENAME_SECRET_4612" not in dl_b.headers["content-disposition"]
    assert "DEF_4612" not in dl_b.headers["content-disposition"]
    assert dl_b.headers["content-disposition"].startswith('attachment; filename="')

    # 2. Non-brace custom regex + legacy file uploaded BEFORE regex was configured
    cid_nb = cli.post(
        "/api/v1/challenges",
        json={"title": "NonBrace Fname", "category": "misc"},
        headers=headers,
    ).json()["id"]
    up_leg = cli.post(
        f"/api/v1/challenges/{cid_nb}/files",
        files={"file": ("ev_CUSTOMTOK_4612.txt", b"hello_nonbrace")},
        headers=headers,
    )
    assert up_leg.status_code == 201
    fid_leg = up_leg.json()["id"]

    # Now set non-brace custom regex -> GET /files and /download redact without mutating DB!
    cli.patch(
        f"/api/v1/challenges/{cid_nb}",
        json={"flag_format_regex": r"CUSTOMTOK_[0-9]+"},
        headers=headers,
    )
    list_nb = cli.get(f"/api/v1/challenges/{cid_nb}/files").json()["items"]
    assert "CUSTOMTOK_4612" not in list_nb[0]["original_filename"]
    dl_nb = cli.get(f"/api/v1/challenges/{cid_nb}/files/{fid_leg}/download")
    assert dl_nb.status_code == 200
    assert dl_nb.content == b"hello_nonbrace"
    assert "CUSTOMTOK_4612" not in dl_nb.headers["content-disposition"]

    # Upload new file after non-brace regex is active -> scrubbed at upload too
    up_nb2 = cli.post(
        f"/api/v1/challenges/{cid_nb}/files",
        files={"file": ("new_CUSTOMTOK_9999.txt", b"hello_nb2")},
        headers=headers,
    )
    assert up_nb2.status_code == 201
    assert "CUSTOMTOK_9999" not in up_nb2.json()["original_filename"]

    # Verify DB row wasn't mutated on GET and storage_relpath uses sha256
    with cli.app.state.session_factory() as db:  # type: ignore[union-attr]
        cf_leg = db.get(ChallengeFile, uuid.UUID(fid_leg))
        assert cf_leg is not None
        assert cf_leg.storage_relpath == f"{cf_leg.sha256[:2]}/{cf_leg.sha256}"


def test_r02_h11_new_04_suspicious_metadata_key_redaction(
    member_client: tuple[TestClient, str],
    tmp_path: Path,
) -> None:
    """H11-NEW-04: Suspicious Pillow & nested metadata keys are replaced with [REDACTED_METADATA_KEY]."""
    cli, csrf = member_client
    headers = {"X-CSRF-Token": csrf}
    custom_rx = r"R7X\{[A-Z0-9_]+\}"

    png_bytes = _make_png(
        [
            ("CTF{KEY_DEF_5501}", "val_1"),
            ("R7X{KEY_CUST_5502}", "val_2"),
            ("R7X_SUSP_PREFIX_5503", "val_3"),
            ("CTF_NORM_KEY_5504", "val_4"),
            ("Comment", "safe prefix R7X{VAL_CUST_5505}"),
            ("Author", "alice"),
            ("CompressedNote", "safe_note_ok"),
        ]
    )

    # 1. Direct extract_metadata check
    png_path = tmp_path / "h11_04.png"
    png_path.write_bytes(png_bytes)
    meta = extract_metadata(
        png_path,
        "png",
        tmp_path,
        run_external_tools=False,
        flag_regex=custom_rx,
    )
    pinfo = meta["pillow"]["info"]
    pinfo_dump = json.dumps(pinfo)
    for forbidden in (
        "KEY_DEF_5501",
        "KEY_CUST_5502",
        "R7X_SUSP_PREFIX_5503",
        "CTF_NORM_KEY_5504",
        "VAL_CUST_5505",
    ):
        assert forbidden not in pinfo_dump
    assert "[REDACTED_METADATA_KEY]" in pinfo
    assert pinfo["Author"] == "alice"
    assert pinfo["CompressedNote"] == "safe_note_ok"
    assert "R7X{***REDACTED***}" in pinfo["Comment"]

    # 2. Nested structure check via _redact_untrusted_structure
    compiled = compile_safe_flag_regex(custom_rx)
    nested = {
        "Author": "alice",
        "R7X{NESTED_KEY_5506}": {"CTF{INNER_KEY_5507}": "inner R7X{INNER_VAL_5508}"},
        "R7X_NESTED_PREF_5509": "ok",
    }
    red_nested = _redact_untrusted_structure(
        nested,
        compiled_custom=compiled,
        custom_literal_prefixes=extract_custom_literal_prefixes(custom_rx),
    )
    red_dump = json.dumps(red_nested)
    for forbidden in ("NESTED_KEY_5506", "INNER_KEY_5507", "INNER_VAL_5508", "R7X_NESTED_PREF_5509"):
        assert forbidden not in red_dump
    assert red_nested["Author"] == "alice"

    # 3. End-to-end upload + GET /analysis API + persisted AnalysisRun
    cid = cli.post(
        "/api/v1/challenges",
        json={"title": "H11-04 Meta Ch", "category": "forensics", "flag_format_regex": custom_rx},
        headers=headers,
    ).json()["id"]
    up = cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("meta_test.png", png_bytes, "image/png")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    ar = cli.get(f"/api/v1/challenges/{cid}/files/{fid}/analysis")
    assert ar.status_code == 200
    ar_json = ar.json()
    ar_dump = json.dumps(ar_json)
    # Actual flag regex matches must never appear anywhere in the entire AnalysisRun response
    for forbidden in ("KEY_DEF_5501", "KEY_CUST_5502", "VAL_CUST_5505"):
        assert forbidden not in ar_dump
    # Suspicious normalized/prefix metadata keys must never appear in metadata or notable sections
    by_section = {r["section"]: r["payload_json"] for r in ar_json["results"]}
    meta_and_notable_dump = json.dumps(
        {"metadata": by_section.get("metadata"), "notable": by_section.get("notable")}
    )
    for forbidden in (
        "KEY_DEF_5501",
        "KEY_CUST_5502",
        "R7X_SUSP_PREFIX_5503",
        "CTF_NORM_KEY_5504",
        "VAL_CUST_5505",
    ):
        assert forbidden not in meta_and_notable_dump
    assert "[REDACTED_METADATA_KEY]" in meta_and_notable_dump
    assert '"Author": "alice"' in meta_and_notable_dump
    assert '"CompressedNote": "safe_note_ok"' in meta_and_notable_dump
