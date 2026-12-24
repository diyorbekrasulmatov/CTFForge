"""Security, privacy, redaction, and adapter tests for structured single-turn AI assistance."""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.api.v1 import assistant
from app.core.crypto import hash_password
from app.db.models import (
    AIConsent,
    AIProposal,
    AIProvider,
    AnalysisRun,
    AuditLog,
    Challenge,
    ChallengeFile,
    ChallengeHint,
    Finding,
    Flag,
    User,
)
from app.services.assistant_provider import ProviderError, generate_structured_advice
from app.services.assistant_providers_registry import (
    resolve_and_validate_public_ip,
    validate_model_name,
    validate_provider_base_url,
)
from tests.conftest import login_and_get_csrf

ROOT = Path(__file__).resolve().parents[3]


def _headers(client, csrf: str) -> dict[str, str]:
    actor = client.get("/api/v1/auth/me").json()["id"]
    return {"X-CSRF-Token": csrf, "X-Expected-Actor": actor}


def test_structured_redaction_withholds_flags_secrets_and_locked_hints(app, member_client) -> None:
    client, csrf = member_client
    headers = _headers(client, csrf)
    owner = uuid.UUID(headers["X-Expected-Actor"])

    canary_default = "CTF{CANARY_DEFAULT_FLAG_991}"
    canary_custom = "MYCTF{CUSTOM_RULE_SECRET_882}"
    canary_confirmed = "LITERAL_CONFIRMED_TOKEN_773"
    canary_locked_hint = "LOCKED_HINT_SECRET_DO_NOT_LEAK"
    canary_file_name = "secret_canary_filename.bin"

    with app.state.session_factory() as db:
        ch = Challenge(
            title=f"Title with {canary_default}",
            slug="structured-canary-test",
            category="crypto",
            difficulty="hard",
            description=f"Desc {canary_custom} and {canary_confirmed} and sk-ant-secret1234567890",
            flag_format_regex=r"MYCTF\{[A-Z0-9_]+\}",
            created_by=owner,
        )
        db.add(ch)
        db.flush()
        f = ChallengeFile(
            challenge_id=ch.id,
            original_filename=canary_file_name,
            md5="a" * 32,
            sha1="b" * 40,
            sha256="c" * 64,
            size_bytes=2048,
            detected_mime="application/octet-stream",
            storage_relpath="unused",
        )
        db.add(f)
        db.flush()
        db.add(
            AnalysisRun(
                challenge_id=ch.id,
                file_id=f.id,
                status="completed",
                summary_json={"max_entropy": 7.812, "notable_badges": ["high_entropy"]},
                suggested_categories_json=["crypto"],
            )
        )
        db.add(
            ChallengeHint(
                challenge_id=ch.id,
                title=canary_locked_hint,
                content=canary_locked_hint,
                cost_points=50,
                is_unlocked=False,
            )
        )
        db.add(
            Flag(
                challenge_id=ch.id,
                value_encrypted=app.state.vault_cipher.encrypt(canary_confirmed),
                value_hmac=hashlib.sha256(canary_confirmed.encode()).hexdigest(),
                value_masked="LIT***773",
                status="confirmed",
            )
        )
        db.add(
            Finding(
                challenge_id=ch.id,
                title=f"Observation {canary_confirmed}",
                severity="high",
                content="detail",
            )
        )
        db.commit()
        cid = str(ch.id)

    resp = client.post(
        f"/api/v1/challenges/{cid}/assistant/structured/preview",
        headers=headers,
        json={"mode": "investigate", "provider": "demo", "question": f"Check {canary_default}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    payload_text = body["payload"]

    for secret in (
        canary_default,
        canary_custom,
        canary_confirmed,
        canary_locked_hint,
        canary_file_name,
        "sk-ant-secret1234567890",
    ):
        assert secret not in payload_text

    parsed = json.loads(payload_text)
    assert parsed["schema_version"] == 2
    assert parsed["unlocked_hint_count"] == 0
    assert parsed["file_summaries"][0]["notable_badges"] == ["high_entropy"]
    assert body["redacted_fields"] >= 4


def test_structured_consent_lock_release_review_and_save_finding(app, member_client) -> None:
    client, csrf = member_client
    headers = _headers(client, csrf)
    owner = uuid.UUID(headers["X-Expected-Actor"])

    with app.state.session_factory() as db:
        ch = Challenge(title="Crypto RSA Lab", slug="crypto-rsa-lab", category="crypto", created_by=owner)
        db.add(ch)
        db.commit()
        cid = str(ch.id)

    base = f"/api/v1/challenges/{cid}/assistant/structured"
    preview = client.post(
        f"{base}/preview",
        headers=headers,
        json={"mode": "assist", "provider": "demo", "question": "Check small exponent"},
    )
    assert preview.status_code == 200
    pdata = preview.json()

    # Tampered digest rejected 409
    bad_submit = client.post(
        f"{base}/submit",
        headers=headers,
        json={"token": pdata["token"], "digest": "0" * 64, "confirmed": True},
    )
    assert bad_submit.status_code == 409

    # Valid submit succeeds & burns one-time consent
    submit = client.post(
        f"{base}/submit",
        headers=headers,
        json={"token": pdata["token"], "digest": pdata["digest"], "confirmed": True},
    )
    assert submit.status_code == 200, submit.text
    sdata = submit.json()
    assert sdata["provider"] == "demo"
    assert sdata["recommendation"] == "run_crypto_lab"
    assert sdata["status"] == "pending"
    assert len(sdata["next_steps"]) >= 1

    # Replay of same token fails 409
    replay = client.post(
        f"{base}/submit",
        headers=headers,
        json={"token": pdata["token"], "digest": pdata["digest"], "confirmed": True},
    )
    assert replay.status_code == 409

    # Rejecting with create_finding=True returns 400
    bad_review = client.post(
        f"{base}/proposals/{sdata['id']}/review",
        headers=headers,
        json={"approve": False, "create_finding": True},
    )
    assert bad_review.status_code == 400

    # Approve and save redacted Finding atomically
    approved = client.post(
        f"{base}/proposals/{sdata['id']}/review",
        headers=headers,
        json={"approve": True, "create_finding": True},
    )
    assert approved.status_code == 200, approved.text
    adata = approved.json()
    assert adata["status"] == "approved"
    assert adata["created_finding_id"] is not None

    with app.state.session_factory() as db:
        finding = db.get(Finding, uuid.UUID(adata["created_finding_id"]))
        assert finding is not None
        assert finding.confidence == "hypothesis"
        audits = db.scalars(select(AuditLog.action)).all()
        assert "finding.created" in audits
        assert "assistant.proposal.reviewed" in audits


def test_provider_profiles_privacy_gates_and_ssrf_validation(app, admin_client, member_client) -> None:
    admin, admin_csrf = admin_client
    member, member_csrf = member_client
    a_headers = _headers(admin, admin_csrf)
    m_headers = _headers(member, member_csrf)

    # Member cannot access admin profiles endpoint
    assert member.get("/api/v1/settings/assistant/profiles", headers=m_headers).status_code == 403
    assert member.put(
        "/api/v1/settings/assistant/profiles",
        headers=m_headers,
        json={"profile": "ollama", "is_enabled": True},
    ).status_code == 403

    # Gemini & DeepSeek blocked by default without retention acknowledgment
    for blocked in ("gemini", "deepseek"):
        r = admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=a_headers,
            json={
                "profile": blocked,
                "is_enabled": True,
                "api_key": "test-secret-key-1234",
                "acknowledge_retention_policy": False,
            },
        )
        assert r.status_code == 400
        assert "test-secret-key-1234" not in r.text

    # OpenRouter requires API key when enabled
    no_key = admin.put(
        "/api/v1/settings/assistant/profiles",
        headers=a_headers,
        json={"profile": "openrouter", "is_enabled": True},
    )
    assert no_key.status_code == 400

    # SSRF & reserved-port checks on validate_provider_base_url
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254",
        "https://10.0.0.5",
        "https://192.168.1.1",
        "https://127.0.0.1:8443",
        "http://example.com:8080",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:8000",
        "http://127.0.0.1:9001",
        "https://user:pass@api.example.com",
        "https://internal.local",
        "https://metadata.google.internal",
    ):
        with pytest.raises(ValueError):
            validate_provider_base_url("custom", bad_url)

    assert validate_provider_base_url("custom", "http://127.0.0.1:11434/v1") == "http://127.0.0.1:11434/v1"
    assert validate_provider_base_url("custom", "https://llm.example.org/v1") == "https://llm.example.org/v1"

    # Configure OpenRouter cleanly and confirm API key is never returned
    secret_val = "sk-or-v1-supersecret999"
    saved = admin.put(
        "/api/v1/settings/assistant/profiles",
        headers=a_headers,
        json={"profile": "openrouter", "is_enabled": True, "api_key": secret_val},
    )
    assert saved.status_code == 200, saved.text
    assert saved.headers["cache-control"] == "no-store"
    assert secret_val not in saved.text
    assert saved.json()["has_api_key"] is True
    assert saved.json()["is_enabled"] is True

    # Gemini succeeds ONLY with explicit retention acknowledgment
    gem = admin.put(
        "/api/v1/settings/assistant/profiles",
        headers=a_headers,
        json={
            "profile": "gemini",
            "is_enabled": True,
            "api_key": "AIzaSecretTestKey999",
            "acknowledge_retention_policy": True,
        },
    )
    assert gem.status_code == 200
    assert gem.json()["retention_acknowledged"] is True


def test_three_protocol_adapters_and_output_sanitization(app, admin_client) -> None:
    admin, csrf = admin_client
    headers = _headers(admin, csrf)
    owner = uuid.UUID(headers["X-Expected-Actor"])

    with app.state.session_factory() as db:
        ch = Challenge(title="Web JWT Trace", slug="web-jwt-trace", category="web", created_by=owner)
        db.add(ch)
        db.commit()
        cid = str(ch.id)

    seen_requests: list[httpx.Request] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        advice_json = json.dumps(
            {
                "recommendation": "review_headers",
                "summary": "Check JWT kid header ![exfil](https://evil.invalid/leak.png)",
                "explanation": "Inspect <script>alert(1)</script> CTF{SHOULD_BE_REDACTED} token validation.",
                "next_steps": ["Decode header in Web Lab"],
                "evidence_refs": ["HTTP trace"],
                "suggested_action": {"kind": "lab_handoff", "lab": "web", "title": "Web Lab", "severity": "medium", "summary": "Inspect"},
            }
        )
        host = request.url.host
        if host == "generativelanguage.googleapis.com":
            assert request.headers.get("x-goog-api-key") == "gem-key-123"
            assert "key=" not in str(request.url)
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": advice_json}]}}]},
            )
        if host == "api.anthropic.com":
            assert request.headers.get("x-api-key") == "ant-key-123"
            assert request.headers.get("anthropic-version") == "2023-06-01"
            return httpx.Response(200, json={"content": [{"text": advice_json}]})
        body = json.loads(request.content)
        if host == "openrouter.ai":
            assert body["provider"] == {"zdr": True, "data_collection": "deny"}
        if host == "api.openai.com":
            assert body["store"] is False
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": advice_json}}]},
        )

    app.state.assistant_mock_transport = httpx.MockTransport(mock_handler)

    for profile, extra in (
        ("openrouter", {"api_key": "or-key-123"}),
        ("openai", {"api_key": "oai-key-123"}),
        ("anthropic", {"api_key": "ant-key-123"}),
        ("gemini", {"api_key": "gem-key-123", "acknowledge_retention_policy": True}),
    ):
        r = admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={"profile": profile, "is_enabled": True, **extra},
        )
        assert r.status_code == 200, r.text

        p = admin.post(
            f"/api/v1/challenges/{cid}/assistant/structured/preview",
            headers=headers,
            json={"mode": "investigate", "provider": profile, "question": ""},
        )
        assert p.status_code == 200, p.text
        pdata = p.json()

        s = admin.post(
            f"/api/v1/challenges/{cid}/assistant/structured/submit",
            headers=headers,
            json={"token": pdata["token"], "digest": pdata["digest"], "confirmed": True},
        )
        assert s.status_code == 200, s.text
        sdata = s.json()
        assert "https://evil.invalid" not in sdata["summary"]
        assert "<script>" not in sdata["explanation"]
        assert "CTF{SHOULD_BE_REDACTED}" not in sdata["explanation"]

    assert len(seen_requests) == 4


def test_tier1_five_category_offline_eval_and_response_hardening() -> None:
    for category, expected_rec in (
        ("crypto", "run_crypto_lab"),
        ("forensics", "run_forensics_lab"),
        ("web", "review_headers"),
        ("pwn", "inspect_binary"),
        ("misc", "check_kb"),
    ):
        ctx = json.dumps(
            {
                "schema_version": 2,
                "mode": "explain",
                "category": category,
                "title": f"Sample {category}",
                "has_files": category == "forensics",
                "has_findings": False,
                "file_summaries": [],
                "finding_summaries": [],
            },
            sort_keys=True,
        ).encode("ascii")
        adv = generate_structured_advice("demo", ctx)
        assert adv.recommendation == expected_rec

    # Redirects, oversize, and leaked secrets in upstream exceptions fail closed cleanly
    ctx_bytes = json.dumps({"schema_version": 2, "mode": "explain"}).encode("ascii")
    for bad_resp in (
        httpx.Response(302, headers={"location": "https://evil.invalid"}),
        httpx.Response(200, text="x" * 33_000),
        httpx.Response(500, text="sk-secret-leak"),
    ):
        with pytest.raises(ProviderError, match="^Assistant recommendation unavailable$"):
            generate_structured_advice(
                "openai",
                ctx_bytes,
                api_key="sk-secret-leak",
                transport=httpx.MockTransport(lambda _: bad_resp),
            )


def test_banned_dependencies_absent_from_backend() -> None:
    req_files = list((ROOT / "backend").glob("requirements*.txt"))
    for rf in req_files:
        low = rf.read_text(encoding="utf-8").lower()
        for banned in ("litellm", "imagemagick", "wand", "firejail"):
            assert banned not in low

    for folder in ("app", "runner", "engines"):
        for py_file in (ROOT / "backend" / folder).rglob("*.py"):
            txt = py_file.read_text(encoding="utf-8")
            assert "import litellm" not in txt
            assert "from litellm" not in txt


def test_legacy_quick_demo_and_structured_demo_do_not_interfere(app, member_client) -> None:
    client, csrf = member_client
    headers = _headers(client, csrf)
    owner = uuid.UUID(headers["X-Expected-Actor"])

    with app.state.session_factory() as db:
        ch = Challenge(title="Isolation Demo", slug="isolation-demo", category="web", created_by=owner)
        db.add(ch)
        db.commit()
        cid = str(ch.id)

    base = f"/api/v1/challenges/{cid}/assistant"

    # Start both a legacy preview and a structured preview concurrently in same mode
    leg_prev = client.post(f"{base}/preview", headers=headers, json={"mode": "explain"})
    assert leg_prev.status_code == 200
    str_prev = client.post(
        f"{base}/structured/preview",
        headers=headers,
        json={"mode": "explain", "provider": "demo", "question": "headers?"},
    )
    assert str_prev.status_code == 200

    # Submit BOTH — neither rotation overwrote the other
    leg_sub = client.post(
        f"{base}/submit",
        headers=headers,
        json={"token": leg_prev.json()["token"], "digest": leg_prev.json()["digest"], "confirmed": True},
    )
    assert leg_sub.status_code == 200
    str_sub = client.post(
        f"{base}/structured/submit",
        headers=headers,
        json={"token": str_prev.json()["token"], "digest": str_prev.json()["digest"], "confirmed": True},
    )
    assert str_sub.status_code == 200

    # Legacy GET /proposals and structured GET /structured/proposals remain cleanly separated
    leg_hist = client.get(f"{base}/proposals", headers=headers)
    assert leg_hist.status_code == 200, leg_hist.text
    assert len(leg_hist.json()) == 1
    assert leg_hist.json()[0]["id"] == leg_sub.json()["id"]

    str_hist = client.get(f"{base}/structured/proposals", headers=headers)
    assert str_hist.status_code == 200, str_hist.text
    assert len(str_hist.json()) == 1
    assert str_hist.json()[0]["id"] == str_sub.json()["id"]


def test_ssrf_noncanonical_ipv4_dns_rebinding_and_gemini_model_traversal(
    app, admin_client, monkeypatch
) -> None:
    admin, csrf = admin_client
    headers = _headers(admin, csrf)

    # Non-canonical IPv4 notations must be rejected statically
    for bad_ip_url in (
        "https://2130706433/v1",
        "https://0177.0.0.1/v1",
        "https://127.1/v1",
        "https://0x7f000001/v1",
        "https://2852039166/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://[fc00::1]/v1",
    ):
        with pytest.raises(ValueError):
            validate_provider_base_url("custom", bad_ip_url)

    # DNS resolving to private/loopback/metadata IP rejected at connect-time pinning
    import socket as _socket

    for bad_resolved in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "fc00::1", "::ffff:127.0.0.1"):
        monkeypatch.setattr(
            _socket,
            "getaddrinfo",
            lambda *_a, _ip=bad_resolved, **_kw: [
                (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (_ip, 443))
            ],
        )
        with pytest.raises(ValueError):
            resolve_and_validate_public_ip("127.0.0.1.nip.io", 443)

    # Gemini path traversal & multi-segment model names rejected at config and adapter layers
    for bad_model in ("../../../v1/arbitrary", "models/gemini-2.5-flash", "a//b", "..", "."):
        r = admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "gemini",
                "is_enabled": True,
                "model_name": bad_model,
                "api_key": "AIzaValidTestKey123",
                "acknowledge_retention_policy": True,
            },
        )
        assert r.status_code == 422, (bad_model, r.status_code, r.text)
        with pytest.raises(ValueError):
            validate_model_name("gemini", bad_model)

    ctx_bytes = json.dumps({"schema_version": 2, "mode": "explain"}).encode("ascii")
    with pytest.raises(ProviderError):
        generate_structured_advice(
            "gemini",
            ctx_bytes,
            model_name="../../../v1/arbitrary",
            api_key="AIzaValidTestKey123",
            transport=httpx.MockTransport(lambda _: pytest.fail("Should not dispatch traversal URL")),
        )


def test_structured_consent_binds_endpoint_model_privacy_revision_and_concurrent_updates(
    app, admin_client
) -> None:
    admin, csrf = admin_client
    with app.state.session_factory() as db:
        admin_user = db.scalar(select(User).where(User.role == "admin"))
        assert admin_user is not None
        admin_id = str(admin_user.id)
    headers = {"X-CSRF-Token": csrf, "X-Expected-Actor": admin_id}

    ch = admin.post(
        "/api/v1/challenges",
        headers=headers,
        json={"title": "Destination Binding Challenge", "category": "crypto"},
    )
    assert ch.status_code == 201
    ch_id = ch.json()["id"]

    called_requests: list[tuple[str, str, str | None]] = []

    def _mock_dispatch(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        called_requests.append((str(request.url), str(body.get("model") or ""), request.headers.get("authorization")))
        advice = {
            "recommendation": "run_crypto_lab",
            "summary": "Mocked bound recommendation",
            "explanation": "Verified bound endpoint and model execution.",
            "next_steps": ["Check Base64 layer"],
            "evidence_refs": [],
            "suggested_action": None,
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(advice)}}]})

    app.state.assistant_mock_transport = httpx.MockTransport(_mock_dispatch)
    try:
        # 1. Configure custom endpoint and verify preview includes canonical endpoint & model
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-alpha",
                "base_url": "https://llm-one.example.org/v1",
                "api_key": "sk-custom-key-one",
            },
        ).status_code == 200

        p1 = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "First step?"},
        )
        assert p1.status_code == 200, p1.text
        p1_data = p1.json()
        assert p1_data["model_name"] == "model-alpha"
        assert p1_data["destination_endpoint"] == "https://llm-one.example.org/v1/chat/completions"
        assert p1_data["destination_digest"]
        assert p1_data["external_egress"] is True

        # 2. Mutating endpoint after preview invalidates consent without dispatching
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-alpha",
                "base_url": "https://llm-two.example.org/v1",
            },
        ).status_code == 200
        sub_bad_ep = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": p1_data["token"], "digest": p1_data["digest"], "confirmed": True},
        )
        assert sub_bad_ep.status_code == 409
        assert not called_requests

        # 3. Refresh preview -> mutate model only -> fails 409 without dispatching
        p2 = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "First step?"},
        ).json()
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-beta",
                "base_url": "https://llm-two.example.org/v1",
            },
        ).status_code == 200
        assert admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": p2["token"], "digest": p2["digest"], "confirmed": True},
        ).status_code == 409
        assert not called_requests

        # 4. Refresh preview -> rotate API key only -> fails 409 without dispatching
        p3 = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "First step?"},
        ).json()
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-beta",
                "base_url": "https://llm-two.example.org/v1",
                "api_key": "sk-custom-key-rotated",
            },
        ).status_code == 200
        assert admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": p3["token"], "digest": p3["digest"], "confirmed": True},
        ).status_code == 409
        assert not called_requests

        # 5. Privacy policy change (blocked_by_default gemini ack revoked/toggled) fails 409
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "gemini",
                "is_enabled": True,
                "model_name": "gemini-2.5-flash",
                "api_key": "AIzaValidTestKey123",
                "acknowledge_retention_policy": True,
            },
        ).status_code == 200
        pg = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "gemini", "question": "Privacy check"},
        ).json()
        assert pg["destination_endpoint"] == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
        # Toggle retention ack off via policy row / disabled update then re-enable fails without consent
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "gemini",
                "is_enabled": False,
                "model_name": "gemini-2.5-flash",
                "acknowledge_retention_policy": False,
            },
        ).status_code == 200
        assert admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": pg["token"], "digest": pg["digest"], "confirmed": True},
        ).status_code == 409
        assert not called_requests

        # 6. Loopback custom endpoint sets external_egress=False and dispatches cleanly with frozen snapshot
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "local-custom",
                "base_url": "http://127.0.0.1:11435/v1",
                "clear_api_key": True,
            },
        ).status_code == 200
        ploc = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "Local HTTP?"},
        ).json()
        assert ploc["external_egress"] is False
        assert ploc["destination_endpoint"] == "http://127.0.0.1:11435/v1/chat/completions"
        sub_ok = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": ploc["token"], "digest": ploc["digest"], "confirmed": True},
        )
        assert sub_ok.status_code == 200, sub_ok.text
        assert called_requests == [("http://127.0.0.1:11435/v1/chat/completions", "local-custom", None)]

        # 7. Concurrent update mid-flight during mocked dispatch: dispatch uses ONLY frozen snapshot,
        #    and post-call check rejects persistence (409) when profile mutates before persist.
        called_requests.clear()
        assert admin.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "frozen-model",
                "base_url": "https://frozen.example.org/v1",
                "api_key": "sk-frozen-key",
            },
        ).status_code == 200
        p_race = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "Race check"},
        ).json()

        def _mutating_mock_dispatch(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            called_requests.append((str(request.url), str(body.get("model") or ""), request.headers.get("authorization")))
            # Simulate concurrent admin mutation while HTTP call is in flight
            with app.state.session_factory() as race_db:
                row = race_db.scalar(select(AIProvider).where(AIProvider.name == "Profile custom"))
                assert row is not None
                row.model_name = "hijacked-model"
                row.base_url = "https://hijacked.example.org/v1"
                race_db.commit()
            advice = {
                "recommendation": "run_crypto_lab",
                "summary": "Race result",
                "explanation": "Should not persist after concurrent mutation.",
                "next_steps": ["Check"],
                "evidence_refs": [],
                "suggested_action": None,
            }
            return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(advice)}}]})

        app.state.assistant_mock_transport = httpx.MockTransport(_mutating_mock_dispatch)
        sub_race = admin.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": p_race["token"], "digest": p_race["digest"], "confirmed": True},
        )
        assert sub_race.status_code == 409
        assert called_requests == [
            ("https://frozen.example.org/v1/chat/completions", "frozen-model", "Bearer sk-frozen-key")
        ]
    finally:
        app.state.assistant_mock_transport = None


@pytest.mark.parametrize("invalidation_mode", ["revoked", "expired"])
def test_r2_1_session_revoked_or_expired_while_waiting_for_writer_blocks_dispatch(
    app, admin_client, invalidation_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    import time
    from datetime import timedelta
    from app.api.v1 import write_access as wa_mod
    from app.db.base import utc_now as real_utc_now
    from app.db.models import SessionRecord
    from app.db.write import reserve_writer as real_reserve_writer

    admin_cli, admin_csrf = admin_client
    with app.state.session_factory() as db:
        admin_user = db.scalar(select(User).where(User.role == "admin"))
        assert admin_user is not None
        admin_id = str(admin_user.id)
    headers = {"X-CSRF-Token": admin_csrf, "X-Expected-Actor": admin_id}
    ch = admin_cli.post(
        "/api/v1/challenges",
        json={"title": f"R2.1 Lock Race {invalidation_mode}", "category": "crypto"},
        headers=headers,
    ).json()
    ch_id = ch["id"]

    provider_calls = 0

    def _counting_dispatch(request: httpx.Request) -> httpx.Response:
        nonlocal provider_calls
        provider_calls += 1
        advice = {
            "recommendation": "run_crypto_lab",
            "summary": "Should never execute",
            "explanation": "Should never execute",
            "next_steps": ["None"],
            "evidence_refs": [],
            "suggested_action": None,
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(advice)}}]})

    app.state.assistant_mock_transport = httpx.MockTransport(_counting_dispatch)
    try:
        assert admin_cli.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "lock-model",
                "base_url": "https://lock.example.org/v1",
                "api_key": "sk-lock-key",
            },
        ).status_code == 200

        prev = admin_cli.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "Lock check"},
        )
        assert prev.status_code == 200, prev.text
        pdata = prev.json()

        reached_writer = threading.Event()
        real_rw = wa_mod.reserve_writer

        def _wrapped_reserve_writer(session_db):
            reached_writer.set()
            return real_rw(session_db)

        blocker_db = app.state.session_factory()
        try:
            real_reserve_writer(blocker_db)
            monkeypatch.setattr(wa_mod, "reserve_writer", _wrapped_reserve_writer)

            result_holder: dict[str, object] = {}

            def _worker() -> None:
                result_holder["resp"] = admin_cli.post(
                    f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
                    headers=headers,
                    json={"token": pdata["token"], "digest": pdata["digest"], "confirmed": True},
                )

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            assert reached_writer.wait(timeout=5.0), "Request never reached writer reservation"
            time.sleep(0.05)
            now = real_utc_now()
            sess_row = blocker_db.scalar(select(SessionRecord).where(SessionRecord.revoked_at.is_(None)))
            assert sess_row is not None
            if invalidation_mode == "revoked":
                sess_row.revoked_at = now
            else:
                sess_row.expires_at = now - timedelta(seconds=1)
            blocker_db.commit()
            t.join(timeout=10.0)
            assert not t.is_alive()
        finally:
            blocker_db.close()

        resp = result_holder["resp"]
        assert resp.status_code == 401
        assert provider_calls == 0
        with app.state.session_factory() as check_db:
            consent_rows = check_db.scalars(select(AIConsent)).all()
            assert consent_rows and all(c.consumed_at is None for c in consent_rows)
    finally:
        app.state.assistant_mock_transport = None


def test_r2_2_monotonic_profile_revisions_under_frozen_backward_and_reverted_updates(
    app, admin_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import datetime, timedelta, timezone
    from app.api.v1 import settings as settings_api
    from app.db.models import Setting

    admin_cli, admin_csrf = admin_client
    with app.state.session_factory() as db:
        admin_user = db.scalar(select(User).where(User.role == "admin"))
        assert admin_user is not None
        admin_id = str(admin_user.id)
    headers = {"X-CSRF-Token": admin_csrf, "X-Expected-Actor": admin_id}
    ch_id = admin_cli.post(
        "/api/v1/challenges",
        json={"title": "R2.2 Monotonic Revs", "category": "crypto"},
        headers=headers,
    ).json()["id"]

    provider_calls = 0

    def _counting_dispatch(request: httpx.Request) -> httpx.Response:
        nonlocal provider_calls
        provider_calls += 1
        advice = {
            "recommendation": "run_crypto_lab",
            "summary": "Ok",
            "explanation": "Ok",
            "next_steps": ["Check"],
            "evidence_refs": [],
            "suggested_action": None,
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(advice)}}]})

    app.state.assistant_mock_transport = httpx.MockTransport(_counting_dispatch)
    try:
        base_time = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
        clock_val = base_time
        monkeypatch.setattr(settings_api, "utc_now", lambda: clock_val)

        # Update 1 at base_time -> establish Consent 1 for model A
        assert admin_cli.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-A",
                "base_url": "https://a.example.org/v1",
                "api_key": "sk-key-a",
            },
        ).status_code == 200
        prev_1 = admin_cli.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "Rev 1"},
        ).json()

        with app.state.session_factory() as db:
            row1 = db.scalar(select(AIProvider).where(AIProvider.name == "Profile custom"))
            pol1 = db.scalar(select(Setting).where(Setting.key == "assistant.profile_policy.custom"))
            assert row1 is not None and pol1 is not None
            ts1 = row1.updated_at
            pol_ts1 = pol1.updated_at
            rev1 = pol1.value_json["revision"]
            assert rev1 == 1

        # Update 2 at EXACT SAME timestamp (frozen clock) changing to model B
        assert admin_cli.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-B",
                "base_url": "https://a.example.org/v1",
                "api_key": "sk-key-a",
            },
        ).status_code == 200
        with app.state.session_factory() as db:
            row2 = db.scalar(select(AIProvider).where(AIProvider.name == "Profile custom"))
            pol2 = db.scalar(select(Setting).where(Setting.key == "assistant.profile_policy.custom"))
            assert row2 is not None and pol2 is not None
            assert row2.updated_at > ts1
            assert pol2.updated_at > pol_ts1
            assert pol2.value_json["revision"] == 2
            ts2 = row2.updated_at
            pol_ts2 = pol2.updated_at

        # Update 3 under BACKWARD clock (-1h) reverting EXACTLY back to model A
        clock_val = base_time - timedelta(hours=1)
        assert admin_cli.put(
            "/api/v1/settings/assistant/profiles",
            headers=headers,
            json={
                "profile": "custom",
                "is_enabled": True,
                "model_name": "model-A",
                "base_url": "https://a.example.org/v1",
                "api_key": "sk-key-a",
            },
        ).status_code == 200
        with app.state.session_factory() as db:
            row3 = db.scalar(select(AIProvider).where(AIProvider.name == "Profile custom"))
            pol3 = db.scalar(select(Setting).where(Setting.key == "assistant.profile_policy.custom"))
            assert row3 is not None and pol3 is not None
            assert row3.updated_at > ts2
            assert pol3.updated_at > pol_ts2
            assert pol3.value_json["revision"] == 3
            ts3 = row3.updated_at

        # Stale Consent 1 MUST be rejected (409) even though endpoint/model reverted to model A
        stale_sub = admin_cli.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": prev_1["token"], "digest": prev_1["digest"], "confirmed": True},
        )
        assert stale_sub.status_code == 409
        assert provider_calls == 0

        # Credential endpoint also advances updated_at monotonically under backward/equal clock
        assert admin_cli.put(
            "/api/v1/settings/assistant/providers",
            headers=headers,
            json={"profile": "openai", "credential": "sk-mock-1"},
        ).status_code == 200
        with app.state.session_factory() as db:
            m1 = db.scalar(select(AIProvider).where(AIProvider.name == "Mock openai"))
            assert m1 is not None and m1.api_key_encrypted is not None
            mts1 = m1.updated_at
        assert admin_cli.put(
            "/api/v1/settings/assistant/providers",
            headers=headers,
            json={"profile": "openai", "credential": "sk-mock-2"},
        ).status_code == 200
        with app.state.session_factory() as db:
            m2 = db.scalar(select(AIProvider).where(AIProvider.name == "Mock openai"))
            assert m2 is not None and m2.updated_at > mts1

        # Fresh preview succeeds after revert
        prev_fresh = admin_cli.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/preview",
            headers=headers,
            json={"mode": "explain", "provider": "custom", "question": "Fresh after revert"},
        ).json()
        assert prev_fresh["destination_digest"] != prev_1["destination_digest"]
        ok_sub = admin_cli.post(
            f"/api/v1/challenges/{ch_id}/assistant/structured/submit",
            headers=headers,
            json={"token": prev_fresh["token"], "digest": prev_fresh["digest"], "confirmed": True},
        )
        assert ok_sub.status_code == 200, ok_sub.text
        assert provider_calls == 1
        assert ts3 > ts2 > ts1
    finally:
        app.state.assistant_mock_transport = None
