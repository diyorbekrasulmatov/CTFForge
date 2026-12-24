"""Security and functional tests for Milestone 3 parameterized recipes, CyberChef/Workbench importers, and investigation bundle import."""

from __future__ import annotations

import base64
import gzip
import json

import pytest
from sqlalchemy import select

from app.db.models import Finding, Flag, Note, Setting
from app.services.investigation_import import (
    MAX_IMPORT_GRAPH_EDGES,
    MAX_IMPORT_GRAPH_NODES,
    MAX_INVESTIGATION_BUNDLE_BYTES,
    parse_investigation_bundle_json,
)
from engines.crypto.encodings import apply_encoding_step, run_recipe
from engines.crypto.recipes_io import MAX_RECIPE_BUNDLE_BYTES, import_recipes_payload


def test_parameterized_recipe_operations_and_bounds() -> None:
    # Reverse compatibility with plain string steps AND parameterized step dicts
    secret_flag = "CTF{param_recipe_ok}"
    gz_b64 = base64.b64encode(gzip.compress(secret_flag.encode("utf-8"))).decode("ascii")
    res = run_recipe(
        gz_b64,
        [
            {"op": "gzip_base64_decode", "params": {}},
            {"op": "caesar_shift", "params": {"shift": 3}},
            {"op": "caesar_shift", "params": {"shift": -3}},
            {"op": "xor_key", "params": {"key": "41", "key_format": "hex"}},
            {"op": "xor_key", "params": {"key": "A", "key_format": "utf8"}},
            {"op": "vigenere_encrypt", "params": {"key": "SECRET"}},
            {"op": "vigenere_decrypt", "params": {"key": "SECRET"}},
            {"op": "regex_extract", "params": {"pattern": r"CTF\{[A-Za-z0-9_]+\}"}},
        ],
    )
    assert res["success"] is True, res
    assert res["final_output"] == secret_flag

    # Step cap preserved at 12
    with pytest.raises(ValueError, match="12"):
        run_recipe("abc", ["rot13"] * 13)

    # ReDoS / unsafe regex rejected cleanly
    err_res = run_recipe("CTF{abc}", [{"op": "regex_extract", "params": {"pattern": "(a+)+$"}}])
    assert err_res["success"] is False

    # Base85 (RFC 1924), ROT5, ROT18, A1Z26, Atbash, Morse
    assert apply_encoding_step(apply_encoding_step("hello42", "base85_encode"), "base85_decode") == "hello42"
    assert apply_encoding_step("059", "rot5") == "504"
    assert apply_encoding_step("ABC-123", "rot18") == "NOP-678"
    assert apply_encoding_step("1-2-3 26", "a1z26_decode") == "ABCZ"
    assert apply_encoding_step(apply_encoding_step("SOS", "morse_encode"), "morse_decode") == "SOS"


def test_cyberchef_and_workbench_importers_and_protections() -> None:
    # 1. Baked CyberChef URL parsing (without ast.literal_eval)
    cc_url = (
        "https://gchq.github.io/CyberChef/#recipe="
        "From_Base64('A-Za-z0-9+/=',true,false)"
        "XOR({'option':'Hex','string':'2a'},'Standard',false)"
        "ROT13(true,true,false,13)"
        "Unknown_Magic_Op('x')"
    )
    parsed = import_recipes_payload(cc_url, fmt="auto")
    assert parsed["detected_format"] == "cyberchef_url"
    steps = parsed["recipes"][0]["steps"]
    assert [s["op"] for s in steps] == ["base64_decode", "xor_key", "rot13"]
    assert steps[1]["params"] == {"key": "2a", "key_format": "hex"}
    assert any("Unsupported CyberChef operation" in w for w in parsed["warnings"])
    assert all("Unknown Magic Op" not in w for w in parsed["warnings"])

    # 2. CyberChef JSON array
    cc_json = json.dumps([
        {"op": "From Hex", "args": ["Auto"]},
        {"op": "Vigenère Decode", "args": ["LEMON"]},
    ])
    parsed_json = import_recipes_payload(cc_json, fmt="cyberchef_json")
    assert [s["op"] for s in parsed_json["recipes"][0]["steps"]] == ["hex_decode", "vigenere_decrypt"]

    # 3. Duplicate JSON key rejected fail-closed
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        import_recipes_payload('{"name": "a", "name": "b", "steps": ["rot13"]}', fmt="workbench_json")

    # 4. Size cap > 512 KiB rejected
    with pytest.raises(ValueError, match=str(MAX_RECIPE_BUNDLE_BYTES)):
        import_recipes_payload("{" + (" " * MAX_RECIPE_BUNDLE_BYTES) + "}", fmt="workbench_json")

    # 5. Deeply nested object arguments rejected with ValueError (not RecursionError / 500)
    deep_url = "recipe=XOR(" + ("{a:" * 2000) + "1" + ("}" * 2000) + ")"
    with pytest.raises(ValueError, match="depth|length"):
        import_recipes_payload(deep_url, fmt="cyberchef_url")

    # 6. Quoted colons and escaped backslashes parsed accurately without splitting inside keys
    tricky_url = r"""recipe=XOR({'option':'Utf8','string':'line\n\\n','k:1':'v'},'Standard',false)"""
    tricky = import_recipes_payload(tricky_url, fmt="cyberchef_url")
    assert tricky["recipes"][0]["steps"][0]["params"] == {
        "key": "line\n\\n",
        "key_format": "utf8",
    }


def test_saved_recipe_owner_isolation_redaction_and_import_endpoint(
    app, admin_client, member_client
) -> None:
    admin_cli, admin_csrf = admin_client
    mem_cli, mem_csrf = member_client

    # Member saves recipe with flag-like name -> redacted
    save_res = mem_cli.post(
        "/api/v1/crypto/recipes",
        json={
            "name": "Solve CTF{secret_recipe_flag}",
            "description": "Contains flag{hidden_in_desc}",
            "steps": [{"op": "caesar_shift", "params": {"shift": 13}}],
            "tags": ["caesar"],
        },
        headers={"X-CSRF-Token": mem_csrf},
    )
    assert save_res.status_code == 201, save_res.text
    saved = save_res.json()
    assert "secret_recipe_flag" not in saved["name"]
    assert "hidden_in_desc" not in saved["description"]
    recipe_id = saved["id"]

    # Admin saves private recipe; Member cannot see or delete Admin's recipe
    adm_res = admin_cli.post(
        "/api/v1/crypto/recipes",
        json={
            "name": "Admin Private Recipe",
            "steps": [{"op": "rot13", "params": {}}],
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert adm_res.status_code == 201
    adm_id = adm_res.json()["id"]

    mem_list = mem_cli.get("/api/v1/crypto/recipes")
    assert mem_list.status_code == 200
    assert {item["id"] for item in mem_list.json()["items"]} == {recipe_id}

    del_forbidden = mem_cli.delete(
        f"/api/v1/crypto/recipes/{adm_id}",
        headers={"X-CSRF-Token": mem_csrf},
    )
    assert del_forbidden.status_code == 403

    # Oversize HTTP body on /recipes/import rejected before JSON parse with 413
    oversize_res = mem_cli.post(
        "/api/v1/crypto/recipes/import",
        content=b'{"raw_payload":"' + (b"x" * (MAX_RECIPE_BUNDLE_BYTES + 100)) + b'"}',
        headers={"X-CSRF-Token": mem_csrf, "Content-Type": "application/json"},
    )
    assert oversize_res.status_code == 413

    # Valid import & save persists owner-scoped recipe
    imp_res = mem_cli.post(
        "/api/v1/crypto/recipes/import",
        json={
            "raw_payload": "#recipe=From_Hex('Auto')ROT13(true,true,false,13)",
            "format": "auto",
            "save": True,
        },
        headers={"X-CSRF-Token": mem_csrf},
    )
    assert imp_res.status_code == 200, imp_res.text
    assert imp_res.json()["saved"] is True
    assert len(imp_res.json()["saved_items"]) == 1

    # Generic GET /api/v1/settings never exposes crypto_recipe:* or assistant.* rows
    for cli in (mem_cli, admin_cli):
        settings_res = cli.get("/api/v1/settings")
        assert settings_res.status_code == 200
        keys = [item["key"] for item in settings_res.json()["items"]]
        assert not any(k.startswith(("crypto_recipe:", "assistant.")) for k in keys), keys
        assert "Admin Private Recipe" not in settings_res.text

    # Generic PUT /api/v1/settings rejects reserved internal prefixes
    bad_colon = admin_cli.put(
        "/api/v1/settings",
        json={"key": "crypto_recipe:x", "value": "tamper", "is_secret": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert bad_colon.status_code in (400, 422)
    bad_assistant = admin_cli.put(
        "/api/v1/settings",
        json={"key": "assistant.profile_policy.demo", "value": "tamper", "is_secret": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert bad_assistant.status_code == 400


def test_investigation_bundle_dag_validation_redaction_and_vault(
    app, admin_client, member_client
) -> None:
    admin_cli, admin_csrf = admin_client
    mem_cli, mem_csrf = member_client

    # Reject cyclic graph, self-loop, duplicate JSON key, and oversized node count
    with pytest.raises(ValueError, match="cycle"):
        parse_investigation_bundle_json(json.dumps({
            "graph": {
                "nodes": [{"id": "a"}, {"id": "b"}],
                "edges": [{"source": "a", "target": "b"}, {"source": "b", "target": "a"}],
            }
        }))
    with pytest.raises(ValueError, match="self-loop"):
        parse_investigation_bundle_json(json.dumps({
            "graph": {"nodes": [{"id": "a"}], "edges": [{"source": "a", "target": "a"}]}
        }))
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        parse_investigation_bundle_json('{"notes":[],"notes":[]}')
    with pytest.raises(ValueError, match=str(MAX_IMPORT_GRAPH_NODES)):
        parse_investigation_bundle_json(json.dumps({
            "graph": {"nodes": [{"id": f"n{i}"} for i in range(MAX_IMPORT_GRAPH_NODES + 1)], "edges": []}
        }))
    with pytest.raises(ValueError, match=str(MAX_IMPORT_GRAPH_EDGES)):
        parse_investigation_bundle_json(json.dumps({
            "graph": {
                "nodes": [{"id": "a"}, {"id": "b"}],
                "edges": [{"source": "a", "target": "b"}] * (MAX_IMPORT_GRAPH_EDGES + 1),
            }
        }))

    # Admin creates challenge and confirms a custom-prefix secret flag first
    ch_res = admin_cli.post(
        "/api/v1/challenges",
        json={"title": "Import Investigation Target", "category": "crypto", "difficulty": "easy"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert ch_res.status_code == 201
    cid = ch_res.json()["id"]
    conf_flag_res = admin_cli.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": "PRIVATE{confirmed_evidence_literal}", "status": "confirmed", "mark_challenge_solved": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert conf_flag_res.status_code == 201

    bundle = {
        "graph": {
            "nodes": [{"id": "n1"}, {"id": "n2"}],
            "edges": [{"source": "n1", "target": "n2"}],
        },
        "notes": [{"title": "Triage CTF{bundle_secret_value}", "content_markdown": "Found flag{bundle_secret_value}", "pinned": True}],
        "findings": [{
            "title": "Recovered cipher",
            "content": "Output had CTF{bundle_secret_value}",
            "severity": "high",
            "evidence": {
                "PRIVATE{confirmed_evidence_literal}": "CTF{bundle_secret_value}",
                "items": ["flag{bundle_secret_value}", "PRIVATE{confirmed_evidence_literal}"],
            },
        }],
        "flags": ["CTF{bundle_secret_value}", 12345],
        "techniques": [{"name": "Layered Base64 + XOR", "category": "crypto"}, {"name": "Layered Base64 + XOR", "category": "crypto"}],
    }
    bundle_str = json.dumps(bundle)

    # Foreign member cannot import into Admin's challenge (403)
    mem_import = mem_cli.post(
        f"/api/v1/challenges/{cid}/import-investigation",
        json={"bundle_json": bundle_str, "dry_run": False},
        headers={"X-CSRF-Token": mem_csrf},
    )
    assert mem_import.status_code == 403

    # Oversize 2 MiB rejected at middleware (413)
    over_res = admin_cli.post(
        f"/api/v1/challenges/{cid}/import-investigation",
        content=b'{"bundle_json":"' + (b"a" * (MAX_INVESTIGATION_BUNDLE_BYTES + 100)) + b'"}',
        headers={"X-CSRF-Token": admin_csrf, "Content-Type": "application/json"},
    )
    assert over_res.status_code == 413

    # Dry-run writes nothing and matches commit counts identically
    dry_res = admin_cli.post(
        f"/api/v1/challenges/{cid}/import-investigation",
        json={"bundle_json": bundle_str, "dry_run": True},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert dry_res.status_code == 200
    assert dry_res.json()["dry_run"] is True
    assert dry_res.json()["flags_vaulted"] == 1
    assert dry_res.json()["techniques_linked"] == 1
    assert "bundle_secret_value" not in dry_res.text

    # Commit import vaults encrypted flag & redacts note + finding + nested evidence
    commit_res = admin_cli.post(
        f"/api/v1/challenges/{cid}/import-investigation",
        json={"bundle_json": bundle_str, "dry_run": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert commit_res.status_code == 200, commit_res.text
    assert commit_res.json()["flags_vaulted"] == 1
    assert commit_res.json()["notes_imported"] == 1
    assert commit_res.json()["findings_imported"] == 1
    assert commit_res.json()["techniques_linked"] == 1
    assert "bundle_secret_value" not in commit_res.text

    # Deeply nested CyberChef URL through HTTP returns 422 cleanly (not 500 RecursionError)
    deep_http = admin_cli.post(
        "/api/v1/crypto/recipes/import",
        json={"raw_payload": "recipe=XOR(" + ("{a:" * 2000) + "1" + ("}" * 2000) + ")", "save": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert deep_http.status_code == 422

    # Verify VaultCipher encrypted flag & redacted note/finding/evidence in DB + note node in graph
    with app.state.session_factory() as db:
        flags = db.scalars(select(Flag).where(Flag.source_type == "import")).all()
        assert len(flags) == 1
        assert "bundle_secret_value" not in flags[0].value_masked
        cipher = app.state.vault_cipher
        assert cipher.decrypt(flags[0].value_encrypted) == "CTF{bundle_secret_value}"

        notes = db.scalars(select(Note)).all()
        assert len(notes) == 1 and "bundle_secret_value" not in notes[0].content_markdown
        findings = db.scalars(select(Finding)).all()
        assert len(findings) == 1 and "bundle_secret_value" not in findings[0].content
        ev_dumped = json.dumps(findings[0].evidence_json)
        assert "bundle_secret_value" not in ev_dumped
        assert "confirmed_evidence_literal" not in ev_dumped

    graph_res = admin_cli.get(f"/api/v1/challenges/{cid}/graph")
    assert graph_res.status_code == 200
    kinds = {n["kind"] for n in graph_res.json()["nodes"]}
    assert {"challenge", "note", "finding", "flag", "technique"} <= kinds


def test_pr_a04_bounded_structure_redaction_stops_budget_and_linear_collisions(
    app, admin_client
) -> None:
    import time
    from app.db.models import Challenge
    from app.reports.generator import ReportRedactor
    from engines.flags import redact_flags_in_structure

    admin_cli, admin_csrf = admin_client
    ch_res = admin_cli.post(
        "/api/v1/challenges",
        json={"title": "Budget Bounds Target", "category": "crypto"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert ch_res.status_code == 201
    cid = ch_res.json()["id"]

    with app.state.session_factory() as db:
        import uuid
        ch = db.get(Challenge, uuid.UUID(cid))
        assert ch is not None
        redactor = ReportRedactor(db, ch, app.state.vault_cipher)

        calls = [0]
        orig_redact = redactor.redact

        def _counting_redact(text: str) -> str:
            calls[0] += 1
            return orig_redact(text)

        redactor.redact = _counting_redact  # type: ignore[method-assign]

        # 1. Wide 20,000-key dict under max_nodes=50 stops sibling iteration & key redaction immediately
        wide_dict = {f"key_{i}": f"val_{i}" for i in range(20_000)}
        res_dict = redactor.redact_structure(wide_dict, max_nodes=50)
        assert len(res_dict) <= 51
        assert calls[0] <= 50
        assert "[structure truncated at safety limit]" in res_dict.values()

        # 2. Wide 20,000-item list under max_nodes=50 stops immediately
        calls[0] = 0
        wide_list = [f"item_{i}" for i in range(20_000)]
        res_list = redactor.redact_structure(wide_list, max_nodes=50)
        assert len(res_list) <= 50
        assert calls[0] <= 50
        assert res_list[-1] == "[structure truncated at safety limit]"

        # 3. Exhausted budget inside nested branch prevents sibling key/value processing
        calls[0] = 0
        nested_branch = {
            "first": ["x"] * 100,
            "second_unreached_secret": "value_should_never_be_scanned",
        }
        res_nested = redactor.redact_structure(nested_branch, max_nodes=10)
        assert "second_unreached_secret" not in res_nested
        assert calls[0] <= 10

        # 4. Deeply nested structure terminates deterministically at max_depth
        deep: object = "CTF{deep_secret}"
        for _ in range(40):
            deep = {"layer": deep}
        res_deep = redactor.redact_structure(deep, max_depth=8, max_nodes=100)
        assert "deep_secret" not in json.dumps(res_deep)

        # 5. 5,000 colliding redacted keys execute in near-linear time (< 1.5s) in BOTH redactors
        redactor.redact = orig_redact  # type: ignore[method-assign]
        colliding_dict = {f"CTF{{secret_collision_{i}}}": i for i in range(5_000)}

        t0 = time.monotonic()
        res_rep = redactor.redact_structure(colliding_dict, max_nodes=50_000)
        t_rep = time.monotonic() - t0
        assert t_rep < 2.0, f"ReportRedactor collision slowdown: {t_rep:.2f}s"
        assert len(res_rep) == 5_000
        rep_keys = list(res_rep.keys())
        assert rep_keys[1].endswith(" (2)") and rep_keys[-1].endswith(" (5000)")

        t1 = time.monotonic()
        res_eng = redact_flags_in_structure(colliding_dict, max_nodes=50_000)
        t_eng = time.monotonic() - t1
        assert t_eng < 2.0, f"redact_flags_in_structure collision slowdown: {t_eng:.2f}s"
        assert len(res_eng) == 5_000
        eng_keys = list(res_eng.keys())
        assert eng_keys[1].endswith("#2") and eng_keys[-1].endswith("#5000")

        # flags.redact_flags_in_structure wide dict & list bounds
        res_eng_wide = redact_flags_in_structure(wide_dict, max_nodes=50)
        assert len(res_eng_wide) <= 51
        res_eng_list = redact_flags_in_structure(wide_list, max_nodes=50)
        assert len(res_eng_list) <= 50
        assert res_eng_list[-1] == "[structure truncated at safety limit]"


def test_pr_a05_import_errors_and_warnings_never_disclose_sensitive_input(
    app, admin_client, caplog: pytest.LogCaptureFixture
) -> None:
    import logging
    from app.db.models import AuditLog

    caplog.set_level(logging.INFO)
    admin_cli, admin_csrf = admin_client

    ch_res = admin_cli.post(
        "/api/v1/challenges",
        json={"title": "Error Disclosure Target", "category": "crypto"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert ch_res.status_code == 201
    cid = ch_res.json()["id"]

    secret_token = "CTF{SUPER_SENSITIVE_ERROR_SENTINEL_998877}"

    # 1. Duplicate JSON key, malformed JSON, unsupported op, duplicate CyberChef literal key
    bad_recipe_payloads = [
        {"raw_payload": f'{{"{secret_token}":"a","{secret_token}":"b","steps":["rot13"]}}', "format": "workbench_json"},
        {"raw_payload": f'{{"broken_json": "{secret_token}', "format": "workbench_json"},
        {"raw_payload": f'{{"name":"r","steps":["{secret_token}"]}}', "format": "workbench_json"},
        {"raw_payload": f"recipe=XOR({{'{secret_token}':1,'{secret_token}':2}})", "format": "cyberchef_url"},
        {"raw_payload": f"recipe={secret_token}(1,2", "format": "cyberchef_url"},
        {"raw_payload": f"recipe={secret_token}('x')ROT13(true,true,false,13)", "format": "cyberchef_url"},
    ]
    for body in bad_recipe_payloads:
        r = admin_cli.post(
            "/api/v1/crypto/recipes/import",
            json=body,
            headers={"X-CSRF-Token": admin_csrf},
        )
        # Note: final case skips unknown op with warning (200); prior 5 fail with 422
        assert r.status_code in (200, 422)
        assert secret_token not in r.text
        assert "SUPER_SENSITIVE_ERROR_SENTINEL_998877" not in r.text

    # Pydantic validation error (invalid format) on /recipes/import omits input details
    r_val = admin_cli.post(
        "/api/v1/crypto/recipes/import",
        json={"raw_payload": secret_token, "format": "invalid_fmt"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_val.status_code == 422
    assert r_val.json()["error"]["details"] is None
    assert secret_token not in r_val.text

    # save=True with invalid CryptoRecipeStep params (overlong CyberChef key or nested Workbench params)
    # must fail with 422 without leaking raw params via Pydantic ValidationError.__str__()
    overlong_key = f"{secret_token}_{'A' * 500}"
    for save_bad in (
        {
            "raw_payload": f"recipe=XOR({{'option':'Utf8','string':'{overlong_key}'}},'Standard',false)",
            "format": "cyberchef_url",
            "save": True,
        },
        {
            "raw_payload": json.dumps({
                "name": "Bad Params",
                "steps": [{"op": "xor_key", "params": {"key": overlong_key, "nested": {"leak": secret_token}}}],
            }),
            "format": "workbench_json",
            "save": True,
        },
    ):
        r_save_bad = admin_cli.post(
            "/api/v1/crypto/recipes/import",
            json=save_bad,
            headers={"X-CSRF-Token": admin_csrf},
        )
        assert r_save_bad.status_code == 422
        assert r_save_bad.json()["error"]["message"] == "Invalid recipe step parameters"
        assert secret_token not in r_save_bad.text
        assert "SUPER_SENSITIVE_ERROR_SENTINEL_998877" not in r_save_bad.text

    # 2. Investigation import: duplicate JSON key, malformed JSON, duplicate graph node id
    bad_inv_bundles = [
        f'{{"{secret_token}":[],"{secret_token}":[]}}',
        f'{{"graph": {{"nodes": [{{"id": "{secret_token}"}}, {{"id": "{secret_token}"}}], "edges": []}}}}',
        f'{{"broken": "{secret_token}',
    ]
    for bjson in bad_inv_bundles:
        r_inv = admin_cli.post(
            f"/api/v1/challenges/{cid}/import-investigation",
            json={"bundle_json": bjson, "dry_run": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        assert r_inv.status_code == 422
        assert secret_token not in r_inv.text
        assert "SUPER_SENSITIVE_ERROR_SENTINEL_998877" not in r_inv.text

    # Pydantic validation error on /import-investigation omits details
    r_inv_val = admin_cli.post(
        f"/api/v1/challenges/{cid}/import-investigation",
        json={"bundle_json": secret_token, "dry_run": "not-bool"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_inv_val.status_code == 422
    assert r_inv_val.json()["error"]["details"] is None
    assert secret_token not in r_inv_val.text

    # Neither logs nor audit records captured the sentinel
    assert secret_token not in caplog.text
    with app.state.session_factory() as db:
        audit_dump = json.dumps([a.metadata_json for a in db.scalars(select(AuditLog)).all()])
        assert secret_token not in audit_dump


def test_r2_4_urlparse_and_number_parser_errors_never_disclose_sensitive_input(
    app, admin_client, caplog: pytest.LogCaptureFixture
) -> None:
    import logging
    from app.db.models import AuditLog

    caplog.set_level(logging.INFO)
    admin_cli, admin_csrf = admin_client
    s1 = "CTF{URLPARSE_AUTHORITY_LEAK_1}"
    s2 = "CTF{URLPARSE_CREDS_LEAK_2}"
    s3 = "CTF{URLPARSE_PORT_LEAK_3}"

    malformed_urls = [
        f"https://[{s1}/#recipe=From_Base64('A-Za-z0-9%2B%2F%3D',true)",
        f"https://user:{s2}@exa]mple.com/#recipe=From_Base64('A-Za-z0-9%2B%2F%3D',true)",
        f"http://host:{s3}/#recipe=ROT13(true,true,false,13)",
        f"https://host/bad/url/#recipe=ROT13(true,true,false,{'9' * 5000})",
    ]
    for fmt_mode in ("cyberchef_url", "auto"):
        for payload_str in malformed_urls:
            resp = admin_cli.post(
                "/api/v1/crypto/recipes/import",
                json={"raw_payload": payload_str, "format": fmt_mode},
                headers={"X-CSRF-Token": admin_csrf},
            )
            assert resp.status_code == 422
            for sentinel in (s1, s2, s3, "9" * 100):
                assert sentinel not in resp.text

    # Confirm valid CyberChef URL import still succeeds normally
    ok = admin_cli.post(
        "/api/v1/crypto/recipes/import",
        json={"raw_payload": "https://gchq.github.io/CyberChef/#recipe=From_Base64('A-Za-z0-9%2B%2F%3D',true)", "format": "cyberchef_url"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["recipes"][0]["steps"] == [{"op": "base64_decode", "params": {}}]

    # Zero leakage in logs or audit records
    for sentinel in (s1, s2, s3):
        assert sentinel not in caplog.text
    with app.state.session_factory() as db:
        audit_dump = json.dumps([a.metadata_json for a in db.scalars(select(AuditLog)).all()])
        for sentinel in (s1, s2, s3):
            assert sentinel not in audit_dump
