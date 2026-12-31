"""Assistant request bodies are bounded after session, origin, and CSRF checks."""

import asyncio
import uuid

import httpx
import pytest

from app.db.models import Challenge


@pytest.fixture
def assistant_endpoint(app, member_client):
    member, csrf = member_client
    actor = member.get("/api/v1/auth/me").json()["id"]
    with app.state.session_factory() as db:
        challenge = Challenge(title="Synthetic", slug="synthetic", created_by=uuid.UUID(actor))
        db.add(challenge)
        db.commit()
        path = f"/api/v1/challenges/{challenge.id}/assistant"
    headers = {"x-csrf-token": csrf, "x-expected-actor": actor, "content-type": "application/json"}
    # Pass a plain mapping between Starlette’s test client and the async HTTPX client.
    return path, headers, dict(member.cookies.items())


def post(app, path, headers, cookies, chunks):
    async def submit():
        async with httpx.AsyncClient(
            base_url="http://testserver", transport=httpx.ASGITransport(app=app), cookies=cookies,
        ) as client:
            return await client.post(path, headers=headers, content=chunks())
    return asyncio.run(submit())


def test_exactly_2048_streamed_bytes_are_replayed(app, assistant_endpoint):
    path, headers, cookies = assistant_endpoint

    async def chunks():
        body = b'{"mode":"assist"}'.ljust(2048)
        yield body[:8]
        yield body[8:]

    response = post(app, path + "/preview", headers, cookies, chunks)
    assert response.status_code == 200
    assert '"mode":"assist"' in response.json()["payload"]


@pytest.mark.parametrize(("suffix", "length"), [
    ("/preview", None),
    ("/submit", "1"),
    (f"/proposals/{uuid.UUID(int=1)}/review", None),
])
def test_rejects_first_chunk_crossing_limit(app, assistant_endpoint, suffix, length):
    path, headers, cookies = assistant_endpoint
    if length is not None:
        headers["content-length"] = length

    async def chunks():
        yield b'private-marker'.ljust(2048)
        yield b'X'
        pytest.fail("Read beyond first oversized chunk")

    response = post(app, path + suffix, headers, cookies, chunks)
    assert response.status_code == 413
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"error": {
        "code": "payload_too_large", "message": "Request body too large", "details": None,
    }}


@pytest.mark.parametrize(("condition", "status"), [
    ("oversized", 413), ("anonymous", 401), ("foreign_origin", 403), ("missing_csrf", 403),
])
def test_early_errors_preserve_security_order(app, assistant_endpoint, condition, status):
    path, headers, cookies = assistant_endpoint
    headers["content-length"] = "2049"
    if condition == "anonymous":
        cookies = {}
    elif condition == "foreign_origin":
        headers["origin"] = "https://foreign.invalid"
    elif condition == "missing_csrf":
        del headers["x-csrf-token"]

    async def chunks():
        pytest.fail("Early rejection read the body")
        yield b""

    response = post(app, path + "/preview", headers, cookies, chunks)
    assert response.status_code == status
    assert response.headers["cache-control"] == "no-store"
