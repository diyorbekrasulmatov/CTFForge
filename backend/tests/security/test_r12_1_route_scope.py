"""Anonymous, CSRF, account, admin and resource checks across the live v1 contract."""

from __future__ import annotations

import secrets
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import Challenge, ChallengeFile, Job, JobArtifact, SavedCommand, Script, Setting, Technique, User


_PUBLIC = {("get", "/health"), ("post", "/auth/login")}
_ADMIN = {("get", "/users"), ("post", "/users"), ("put", "/settings"), ("get", "/audit")}
_ADMIN |= {("get", "/scopes"), ("post", "/scopes"), ("post", "/scopes/{scope_id}/revoke")}
_ADMIN |= {(method, "/settings/assistant/providers") for method in ("get", "put")}
_ADMIN |= {(method, "/settings/assistant/profiles") for method in ("get", "put")}
_FILTERED = {
    ("get", "/challenges"), ("get", "/jobs"), ("get", "/dashboard/summary"),
    ("get", "/reports/export-solved"),
    ("get", "/kb/search"), ("get", "/kb/stats"), ("get", "/kb/writeups"),
    ("get", "/kb/techniques"), ("get", "/kb/commands"),
    ("get", "/crypto/recipes"),
}
_ACCOUNT = {
    ("post", "/auth/logout"), ("get", "/auth/me"), ("get", "/auth/csrf"),
    ("get", "/settings"), ("post", "/challenges"), ("get", "/tools"),
    ("get", "/crypto/catalog"), ("get", "/forensics/catalog"),
    ("post", "/crypto/frequency"), ("post", "/crypto/hash"),
    ("post", "/crypto/recipes"), ("post", "/crypto/recipes/import"),
    ("post", "/kb/techniques"), ("post", "/kb/commands"),
}


def _foreign_fixture(app):
    with app.state.session_factory() as db:
        owner = db.scalar(select(User).where(User.role == "admin"))
        challenge = Challenge(
            title="Private owner example", slug="private-owner-example",
            description="Private annotation", created_by=owner.id, status="solved",
        )
        db.add(challenge)
        db.flush()
        sample = ChallengeFile(
            challenge_id=challenge.id, original_filename="private-example.txt",
            md5="a" * 32, sha1="a" * 40, sha256="b" * 64, size_bytes=1,
            detected_mime="text/plain", storage_relpath="unused",
        )
        db.add(sample)
        db.flush()
        job = Job(
            challenge_id=challenge.id, file_id=sample.id, tool_id="file",
            status="succeeded", stdout_preview="Private output",
        )
        db.add(job)
        db.flush()
        artifact = JobArtifact(
            job_id=job.id, challenge_id=challenge.id, artifact_type="stdout",
            name="private-result.txt", sha256="c" * 64, storage_relpath="unused", size_bytes=1,
        )
        db.add(artifact)
        technique = Technique(
            name="Private technique", category="crypto", description="Private tech", created_by=owner.id,
        )
        db.add(technique)
        saved_cmd = SavedCommand(
            tool_id="file", name="Private command", description="Private cmd",
            params_json={"brief": True, "mime": False}, tags_json=[], created_by=owner.id,
        )
        db.add(saved_cmd)
        script = Script(
            challenge_id=challenge.id, created_by=owner.id, name="Private script",
            code="print('ok')", code_sha256="d" * 64, is_approved=False,
        )
        db.add(script)
        saved_recipe_id = uuid.uuid4()
        db.add(
            Setting(
                key=f"crypto_recipe:{owner.id}:{saved_recipe_id}",
                value_json={
                    "name": "Private owner example recipe",
                    "description": "Private annotation",
                    "steps": [{"op": "rot13", "params": {}}],
                    "tags": [],
                },
                is_secret=False,
                updated_by=owner.id,
            )
        )
        db.commit()
        return dict(challenge_id=str(challenge.id), job_id=str(job.id), scope_id=str(uuid.uuid4()),
                    artifact_id=str(artifact.id), file_id=str(sample.id),
                    hint_id=str(uuid.uuid4()), flag_id=str(uuid.uuid4()), proposal_id=str(uuid.uuid4()),
                    finding_id=str(uuid.uuid4()), note_id=str(uuid.uuid4()),
                    technique_id=str(technique.id), command_id=str(saved_cmd.id), script_id=str(script.id),
                    recipe_id=str(saved_recipe_id))


def _request_data(body, ids):
    if body.startswith("Body_upload_challenge_file"):
        return {"files": {"file": ("tiny.txt", b"evidence", "text/plain")}}
    if body == "UserCreateRequest":
        return {"json": {"username": "local_test", "password": secrets.token_urlsafe(28)}}
    if not body:
        return {}
    if body.startswith(("Challenge", "Hint", "Note", "Finding", "Writeup")):
        return {"json": {"title": "Example"}}
    samples = {
        "PreviewRequest": {"mode": "explain"},
        "StructuredPreviewRequest": {"mode": "explain", "provider": "demo", "question": "triage"},
        "SubmitRequest": {"token": "a" * 43, "digest": "b" * 64, "confirmed": True},
        "ReviewRequest": {"approve": True},
        "StructuredReviewRequest": {"approve": True, "create_finding": False},
        "ProviderProfileUpdate": {"profile": "ollama", "is_enabled": True},
        "ScopeCreateRequest": {"target": "192.0.2.1", "tools": ["http_headers"],
                               "duration_minutes": 15, "confirmed": True},
        "SettingUpdateRequest": {"key": "local_setting", "value": 1},
        "JobCreateRequest": {"file_id": ids["file_id"], "tool_id": "file"},
        "FlagCreateRequest": {"value": "example"},
        "FlagUpdateRequest": {"status": "candidate"},
        "CryptoRecipeRequest": {"text": "example", "steps": ["rot13"]},
        "CryptoClassicalRequest": {"cipher": "caesar", "text": "example"},
        "CryptoXorRequest": {"input_data": "example"},
        "CryptoSymmetricRequest": {"input_data": "example"},
        "CryptoAutoSolveRequest": {"text": "example"},
        "ForensicsImageRequest": {"mode": "png_chunks"},
        "TechniqueCreateRequest": {"name": "Example Technique", "category": "misc"},
        "SavedCommandCreateRequest": {"tool_id": "file", "name": "Example Preset", "params": {"brief": True}},
        "ScriptCreateRequest": {"name": "Example Script", "code": "print(1)"},
        "ScriptUpdateRequest": {"description": "Updated"},
        "ScriptApproveRequest": {"expected_sha256": "d" * 64},
        "ScriptRunRequest": {"expected_sha256": "d" * 64},
        "SavedRecipeCreateRequest": {"name": "Example Recipe", "steps": [{"op": "rot13", "params": {}}]},
        "RecipeImportRequest": {"raw_payload": '{"name":"Ex","steps":[{"op":"rot13","params":{}}]}', "save": False},
        "InvestigationImportRequest": {"bundle_json": "{}", "dry_run": True},
    }
    return {"json": samples.get(body, {})}


def test_api_access_matrix(app, member_client):
    """Classify new v1 operations and exercise auth before expensive handlers can run."""
    client, csrf = member_client
    ids = _foreign_fixture(app)
    actor_id = client.get("/api/v1/auth/me").json()["id"]
    markers = (
        "Private owner example", "Private annotation", "Private output",
        "private-example.txt", "private-result.txt", "Private technique", "Private command",
        ids["challenge_id"], ids["job_id"],
    )
    schema = app.openapi()
    components = schema["components"]["schemas"]
    seen = set()
    scopes = 0
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/v1/health").status_code == 200
        assert anonymous.post("/api/v1/auth/login", json={}).status_code == 422
        for template, methods in schema["paths"].items():
            if not template.startswith("/api/v1/"):
                continue
            path = template.removeprefix("/api/v1")
            url = template.format(**ids)
            for method, spec in methods.items():
                op = method, path
                seen.add(op)
                if op in _PUBLIC:
                    continue
                assert anonymous.request(method, url).status_code == 401, op
                if method != "get":
                    assert client.request(method, url).status_code == 403, op
                if op in _ACCOUNT:
                    continue

                content = spec.get("requestBody", {}).get("content", {})
                ref = next(iter(content.values()), {}).get("schema", {}).get("$ref", "")
                body = ref.rsplit("/", 1)[-1]
                kwargs = _request_data(body, ids)
                scoped_body = "challenge_id" in components.get(body, {}).get("properties", {})
                if scoped_body:
                    kwargs["json"]["challenge_id"] = ids["challenge_id"]
                scoped = (
                    scoped_body
                    or "{challenge_id}" in path
                    or "{job_id}" in path
                    or "{technique_id}" in path
                    or "{command_id}" in path
                    or "{recipe_id}" in path
                )
                assert scoped or op in _FILTERED or op in _ADMIN, op
                if scoped:
                    scopes += 1
                result = client.request(method, url, headers={"X-CSRF-Token": csrf, "X-Expected-Actor": actor_id}, **kwargs)
                assert result.status_code == (200 if op in _FILTERED else 403), op
                assert all(marker not in result.text for marker in markers), op
    assert _PUBLIC | _ACCOUNT | _FILTERED | _ADMIN <= seen
    assert scopes == len(seen - _PUBLIC - _ACCOUNT - _FILTERED - _ADMIN)
