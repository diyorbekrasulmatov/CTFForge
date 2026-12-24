"""Security & integration tests for Phase 9: KB FTS5 search, Investigation Graph, and Safe Scripts."""

from __future__ import annotations

import hashlib
import pytest

from engines.scripts.validator import ScriptPolicyError, validate_safe_python_script


@pytest.mark.parametrize(
    "bad_code",
    [
        "import os\nprint(os.listdir('.'))",
        "import subprocess\nsubprocess.run(['id'])",
        "from sys import exit\nexit(0)",
        "import socket",
        "import pathlib",
        "import urllib.request",
        "from math import *",
        "from . import foo",
        "print(open('/etc/passwd').read())",
        "eval('1+1')",
        "exec('x=1')",
        "__import__('os')",
        "getattr(str, '__class__')",
        "().__class__.__base__.__subclasses__()",
        "x = globals()",
        "y = locals()",
        "type('Evil', (), {})",
        "async def f(): pass",
        "print('ok')\x00",
        "x = 1\n" * 2000,
        # Reviewer-identified CPython sandbox escape vectors (Findings #1 & #2)
        "import codecs\nprint(codecs.builtins)",
        "import codecs\nprint(codecs.sys)",
        "from codecs import builtins",
        "from codecs import open",
        "import json\nprint(json.codecs)",
        "import collections\nprint(collections._sys)",
        "import urllib.parse\nprint(urllib.parse.warnings)",
        "g = (x for x in [1])\nprint(g.gi_frame.f_builtins)",
        "print('{0.__class__}'.format(1))",
        "print('{x}'.format_map({'x': 1}))",
        "t = type\nprint(t('Evil', (), {}))",
        "args = ('Evil', (), {})\nprint(type(*args))",
        "-" * 16000 + "1",
    ],
)
def test_script_validator_blocks_unsafe_python(bad_code: str) -> None:
    with pytest.raises(ScriptPolicyError):
        validate_safe_python_script(bad_code)


def test_script_validator_allows_safe_offline_modules() -> None:
    code = (
        "import base64, binascii, codecs, collections, hashlib, hmac, html, "
        "itertools, json, math, re, string, struct, zlib\n"
        "from urllib.parse import unquote\n"
        "print(hashlib.sha256(b'abc').hexdigest()[:8], unquote('%41'))\n"
    )
    res = validate_safe_python_script(code)
    assert res.code_sha256 == hashlib.sha256(code.encode("utf-8")).hexdigest()
    assert "hashlib" in res.imports_used
    assert "urllib.parse" in res.imports_used


def test_ast_interpreter_blocks_runtime_escape_attempts(tmp_path) -> None:
    from engines.scripts.interpreter import SafeAstInterpreter
    from runner.executor import execute_safe_script
    from engines.scripts.validator import compute_code_sha256

    # Runtime attribute allowlist blocks anything outside pure-data facades
    code = (
        "import base64, hashlib, json, zlib, codecs, collections, math, re, struct\n"
        "from urllib.parse import unquote\n"
        "print(base64.b64encode(INPUT_BYTES).decode('ascii'))\n"
        "print(hashlib.sha256(INPUT_BYTES).hexdigest()[:12])\n"
        "print(codecs.encode('uryyb', 'rot_13'))\n"
        "print(json.dumps(collections.Counter('aab'), sort_keys=True))\n"
        "print(unquote('%43%54%46'), math.gcd(12, 18), struct.unpack('>H', b'\\x00\\x2a')[0])\n"
        "print(zlib.decompress(zlib.compress(b'ok')).decode('ascii'))\n"
        "print(re.findall(r'[0-9]+', 'a1b22'))\n"
    )
    res = execute_safe_script(
        code=code,
        expected_sha256=compute_code_sha256(code),
        workdir_base=tmp_path / "work",
        input_bytes=b"hello",
    )
    assert res.status == "succeeded" and res.exit_code == 0, res.stderr
    assert "aGVsbG8=" in res.stdout
    assert "hello" in res.stdout
    assert '{"a": 2, "b": 1}' in res.stdout
    assert "CTF 6 42" in res.stdout

    # Runtime step cap halts infinite loops cleanly without waiting for OS kill
    loop_code = "while True:\n    pass\n"
    loop_res = execute_safe_script(
        code=loop_code,
        expected_sha256=compute_code_sha256(loop_code),
        workdir_base=tmp_path / "work",
    )
    assert loop_res.status == "failed" and "PolicyError" in loop_res.stderr
    # Confirm interpreter directly refuses non-allowlisted attributes even if constructed
    with pytest.raises(ScriptPolicyError):
        SafeAstInterpreter(b"").run("import codecs\ncodecs.builtins\n")


def test_safe_script_lifecycle_hash_binding_redaction_and_timeout(admin_client, member_client) -> None:
    admin, admin_csrf = admin_client
    member, member_csrf = member_client
    ah = {"X-CSRF-Token": admin_csrf}
    mh = {"X-CSRF-Token": member_csrf}

    # Create a member-owned challenge with custom flag regex and a confirmed flag
    ch = member.post(
        "/api/v1/challenges",
        headers=mh,
        json={"title": "Script Lab Target", "category": "crypto", "flag_format_regex": r"MYCTF\{[a-z0-9_]{4,24}\}"},
    )
    assert ch.status_code == 201
    cid = ch.json()["id"]

    # Confirm a flag so confirmed-value redaction is also exercised
    flag_resp = member.post(
        f"/api/v1/challenges/{cid}/flags",
        headers=mh,
        json={"value": "MYCTF{script_secret_99}", "status": "confirmed"},
    )
    assert flag_resp.status_code == 201

    # Upload a benign file for script input
    up = member.post(
        f"/api/v1/challenges/{cid}/files",
        headers=mh,
        files={"file": ("sample.txt", b"hello_ctfforge_MYCTF{script_secret_99}", "text/plain")},
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    # Reject unsafe script creation
    bad = member.post(
        f"/api/v1/challenges/{cid}/scripts",
        headers=mh,
        json={"name": "Bad Script", "code": "import os\nprint(os.getcwd())"},
    )
    assert bad.status_code == 422

    # Create safe script
    code_v1 = (
        "import hashlib\n"
        "print('len=', len(INPUT_BYTES))\n"
        "print('sha=', hashlib.sha256(INPUT_BYTES).hexdigest()[:12])\n"
        "print('echo=', INPUT_TEXT)\n"
    )
    sc = member.post(
        f"/api/v1/challenges/{cid}/scripts",
        headers=mh,
        json={"name": "Hash & Echo", "description": "Inspects input bytes", "code": code_v1},
    )
    assert sc.status_code == 201
    assert sc.headers["cache-control"] == "no-store"
    sid = sc.json()["id"]
    sha_v1 = sc.json()["code_sha256"]
    assert sc.json()["is_approved"] is False

    # Cannot run before explicit approval
    unapproved_run = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/run",
        headers=mh,
        json={"expected_sha256": sha_v1},
    )
    assert unapproved_run.status_code == 409

    # Wrong hash fails approval
    bad_approve = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/approve",
        headers=mh,
        json={"expected_sha256": "0" * 64},
    )
    assert bad_approve.status_code == 409

    # Exact hash approves script
    ok_approve = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/approve",
        headers=mh,
        json={"expected_sha256": sha_v1},
    )
    assert ok_approve.status_code == 200
    assert ok_approve.json()["is_approved"] is True

    # Run against uploaded challenge file: flag MUST be redacted from stdout!
    run_res = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/run",
        headers=mh,
        json={"expected_sha256": sha_v1, "file_id": fid},
    )
    assert run_res.status_code == 200
    assert run_res.headers["cache-control"] == "no-store"
    body = run_res.json()
    assert body["status"] == "succeeded"
    assert body["exit_code"] == 0
    assert "len= 38" in body["stdout"]
    assert "MYCTF{script_secret_99}" not in body["stdout"]
    assert "script_secret_99" not in body["stdout"]

    # Editing script code resets is_approved to False and changes SHA-256
    code_v2 = "while True:\n    pass\n"
    upd = member.patch(
        f"/api/v1/challenges/{cid}/scripts/{sid}",
        headers=mh,
        json={"code": code_v2},
    )
    assert upd.status_code == 200
    assert upd.json()["is_approved"] is False
    sha_v2 = upd.json()["code_sha256"]
    assert sha_v2 != sha_v1

    # Old hash fails to run
    stale_run = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/run",
        headers=mh,
        json={"expected_sha256": sha_v1},
    )
    assert stale_run.status_code == 409

    # Approve infinite-loop script and verify CPU/wall-timeout enforcement
    assert member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/approve",
        headers=mh,
        json={"expected_sha256": sha_v2},
    ).status_code == 200
    loop_run = member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/run",
        headers=mh,
        json={"expected_sha256": sha_v2},
    )
    assert loop_run.status_code == 200
    assert loop_run.json()["status"] in ("timed_out", "failed")

    # Archived challenge blocks script run/create/approve
    assert member.patch(f"/api/v1/challenges/{cid}", headers=mh, json={"status": "archived"}).status_code == 200
    assert member.post(
        f"/api/v1/challenges/{cid}/scripts/{sid}/run",
        headers=mh,
        json={"expected_sha256": sha_v2},
    ).status_code == 409
    assert admin.get(f"/api/v1/challenges/{cid}/scripts").status_code == 200


def test_kb_fts5_search_redaction_isolation_techniques_commands_and_graph(admin_client, member_client) -> None:
    admin, admin_csrf = admin_client
    member, member_csrf = member_client
    ah = {"X-CSRF-Token": admin_csrf}
    mh = {"X-CSRF-Token": member_csrf}

    # Admin creates a private challenge that member MUST NOT see in KB search/stats/writeups
    admin_ch = admin.post(
        "/api/v1/challenges",
        headers=ah,
        json={"title": "Admin Secret RSA Challenge", "category": "crypto", "points": 500},
    ).json()
    admin_cid = admin_ch["id"]
    admin.put(
        f"/api/v1/challenges/{admin_cid}/writeup",
        headers=ah,
        json={
            "title": "Admin Private Wiener Writeup",
            "content_markdown": "Recovered private key using Wiener continued fractions CTF{admin_only_secret_flag}.",
            "lessons_learned": "Check small d.",
            "is_published_kb": True,
        },
    )

    # Member creates own challenge with confirmed flag + published KB writeup
    m_ch = member.post(
        "/api/v1/challenges",
        headers=mh,
        json={"title": "Forensics PNG LSB Puzzle", "category": "forensics", "points": 250},
    ).json()
    m_cid = m_ch["id"]
    member.post(
        f"/api/v1/challenges/{m_cid}/flags",
        headers=mh,
        json={"value": "CTF{hidden_in_writeup_42}", "status": "confirmed"},
    )
    member.post(
        f"/api/v1/challenges/{m_cid}/files",
        headers=mh,
        files={"file": ("puzzle.bin", b"PNG_HEADER_STUB", "application/octet-stream")},
    )
    member.post(
        f"/api/v1/challenges/{m_cid}/findings",
        headers=mh,
        json={"title": "LSB plane anomaly", "category": "forensics", "content": "Detected bit-plane parity shift"},
    )
    wu = member.put(
        f"/api/v1/challenges/{m_cid}/writeup",
        headers=mh,
        json={
            "title": "PNG Bit-Plane Extraction Guide",
            "content_markdown": "Extracted LSB channel to recover CTF{hidden_in_writeup_42}.",
            "lessons_learned": "Inspect red channel bit 0 first.",
            "is_published_kb": True,
        },
    )
    assert wu.status_code == 200
    assert wu.json()["is_published_kb"] is True

    # Techniques CRUD & linking
    tech = member.post(
        "/api/v1/kb/techniques",
        headers=mh,
        json={
            "name": "PNG LSB Steganography",
            "category": "forensics",
            "description": "Least significant bit embedding across RGB channels.",
            "indicators": ["low entropy tail", "even pixel distribution"],
            "references": ["https://example.invalid/lsb"],
        },
    )
    assert tech.status_code == 201
    tid = tech.json()["id"]

    # Duplicate technique name returns 409
    assert member.post(
        "/api/v1/kb/techniques",
        headers=mh,
        json={"name": "PNG LSB Steganography", "category": "forensics"},
    ).status_code == 409

    # Link technique to challenge
    link = member.post(f"/api/v1/challenges/{m_cid}/techniques/{tid}", headers=mh)
    assert link.status_code == 201

    # Saved typed tool preset (allowlisted offline tool only)
    bad_cmd = member.post(
        "/api/v1/kb/commands",
        headers=mh,
        json={"tool_id": "bash", "name": "Nope", "params": {}},
    )
    assert bad_cmd.status_code == 422

    bad_params = member.post(
        "/api/v1/kb/commands",
        headers=mh,
        json={"tool_id": "strings", "name": "Bad Flags", "params": {"shell_arg": "; id"}},
    )
    assert bad_params.status_code == 422

    ok_cmd = member.post(
        "/api/v1/kb/commands",
        headers=mh,
        json={
            "tool_id": "strings",
            "name": "UTF-16LE Long Strings",
            "description": "Extract 8+ char UTF-16LE strings with hex offsets",
            "params": {"min_len": 8, "encoding": "l", "offset_radix": "x"},
            "tags": ["forensics", "strings"],
        },
    )
    assert ok_cmd.status_code == 201
    assert "-e l" in ok_cmd.json()["equivalent_cli"]

    # KB FTS5 search: member finds own writeup/technique/command, NEVER sees admin's challenge or raw flags
    s1 = member.get("/api/v1/kb/search?q=LSB")
    assert s1.status_code == 200
    assert s1.headers["cache-control"] == "no-store"
    s1_body = s1.json()
    assert s1_body["engine"] == "sqlite_fts5"
    assert s1_body["total"] >= 3
    assert "CTF{hidden_in_writeup_42}" not in s1.text
    assert "hidden_in_writeup_42" not in s1.text

    # Searching for plaintext flag yields ZERO matches (redacted before FTS indexing!)
    s_flag = member.get("/api/v1/kb/search?q=hidden_in_writeup_42")
    assert s_flag.status_code == 200
    assert s_flag.json()["total"] == 0

    # Searching for admin's private keyword returns ZERO hits for member
    s_priv = member.get("/api/v1/kb/search?q=Wiener")
    assert s_priv.status_code == 200
    assert s_priv.json()["total"] == 0

    # Published KB writeups redact flags and isolate member from admin
    kb_wus = member.get("/api/v1/kb/writeups")
    assert kb_wus.status_code == 200
    assert kb_wus.headers["cache-control"] == "no-store"
    assert len(kb_wus.json()["items"]) == 1
    assert "hidden_in_writeup_42" not in kb_wus.text
    assert "Admin Private Wiener Writeup" not in kb_wus.text

    # KB stats scoped to member
    stats = member.get("/api/v1/kb/stats")
    assert stats.status_code == 200
    st = stats.json()
    assert st["total_challenges"] == 1
    assert st["published_writeups"] == 1
    assert st["techniques_count"] >= 1
    assert st["saved_commands_count"] >= 1
    assert st["top_techniques"][0]["name"] == "PNG LSB Steganography"

    # Investigation graph returns DAG nodes & edges, masks flags, blocks foreign member
    graph = member.get(f"/api/v1/challenges/{m_cid}/graph")
    assert graph.status_code == 200
    assert graph.headers["cache-control"] == "no-store"
    g = graph.json()
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"challenge", "file", "finding", "flag", "technique", "writeup"} <= kinds
    assert len(g["edges"]) >= 5
    assert "hidden_in_writeup_42" not in graph.text

    # Member cannot access admin's investigation graph
    assert member.get(f"/api/v1/challenges/{admin_cid}/graph").status_code == 403

    # /challenges/{id}/techniques enforces Cache-Control: no-store
    ct_resp = member.get(f"/api/v1/challenges/{m_cid}/techniques")
    assert ct_resp.status_code == 200 and ct_resp.headers["cache-control"] == "no-store"

    # FTS5 operator / punctuation queries do not error or inject SQL
    for odd_q in ('"unterminated', "OR NOT AND *", "NEAR(a,b)", "'; DROP TABLE challenges; --", "!!!"):
        r = member.get("/api/v1/kb/search", params={"q": odd_q})
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"

    # Admin private technique & saved command are isolated from member listings & search
    admin_tech = admin.post(
        "/api/v1/kb/techniques",
        headers=ah,
        json={"name": "Admin Secret Technique", "category": "rev", "description": "Admin only"},
    )
    assert admin_tech.status_code == 201
    admin_tid = admin_tech.json()["id"]
    assert "Admin Secret Technique" not in member.get("/api/v1/kb/techniques").text
    assert member.post(f"/api/v1/challenges/{m_cid}/techniques/{admin_tid}", headers=mh).status_code == 403
    # Per-owner uniqueness: member can create a technique with the exact same name without cross-user 409 oracle
    same_name_member = member.post(
        "/api/v1/kb/techniques",
        headers=mh,
        json={"name": "Admin Secret Technique", "category": "rev", "description": "Member own copy"},
    )
    assert same_name_member.status_code == 201

    # Archiving challenge prevents deleting a linked technique (no silent cascade unlink on archived challenge)
    assert member.patch(f"/api/v1/challenges/{m_cid}", headers=mh, json={"status": "archived"}).status_code == 200
    assert member.delete(f"/api/v1/kb/techniques/{tid}", headers=mh).status_code == 409


def test_kb_fail_closed_on_corrupted_confirmed_flag(app, member_client) -> None:
    from sqlalchemy import select
    from app.db.models import Flag

    member, csrf = member_client
    mh = {"X-CSRF-Token": csrf}
    cid = member.post(
        "/api/v1/challenges",
        headers=mh,
        json={"title": "Corrupt Flag Challenge", "category": "crypto"},
    ).json()["id"]
    member.post(
        f"/api/v1/challenges/{cid}/flags",
        headers=mh,
        json={"value": "plain_secret_token_999", "status": "confirmed"},
    )
    member.put(
        f"/api/v1/challenges/{cid}/writeup",
        headers=mh,
        json={
            "title": "Secret Token Writeup",
            "content_markdown": "Contains plain_secret_token_999 inside body.",
            "is_published_kb": True,
        },
    )
    # Corrupt encrypted flag ciphertext to trigger ReportProtectionError
    with app.state.session_factory() as db:
        fl = db.scalars(select(Flag)).one()
        fl.value_encrypted = "corrupted-not-valid-fernet"
        db.commit()

    # KB search and KB writeups MUST fail closed (omit unredactable challenge/writeup)
    s = member.get("/api/v1/kb/search?q=Secret")
    assert s.status_code == 200 and s.json()["total"] == 0
    assert "plain_secret_token_999" not in s.text
    w = member.get("/api/v1/kb/writeups")
    assert w.status_code == 200 and w.json()["items"] == []
    # Investigation graph MUST fail closed with 409
    assert member.get(f"/api/v1/challenges/{cid}/graph").status_code == 409
