"""Tool status must separate "installed", "checked in the sandbox" and "a job really succeeded"."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.v1 import findings, jobs
from app.db.models import Challenge, Job, User
from runner import executor
from runner.registry.tools import TOOL_REGISTRY, ToolSpec
from runner.validators import offline_tools

SANDBOX_OK = {"available": True, "bwrap": True, "seccomp": True, "engine": "bwrap+seccomp", "reason": None}
SANDBOX_DOWN = {
    "available": False, "bwrap": False, "seccomp": False, "engine": "none", "reason": "bwrap binary not found",
}
ON_DISK = {"available": True, "binary_path": "/usr/bin/file", "version": "file-5.46"}
SPEC = TOOL_REGISTRY["file"]


@pytest.fixture()
def fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the shipped default policy; the shared app fixture opts in to host execution."""
    monkeypatch.setattr(executor, "_ALLOW_UNCONFINED", False)


def _set_sandbox(monkeypatch: pytest.MonkeyPatch, probe: dict[str, object]) -> None:
    for module in (executor, jobs, findings):
        monkeypatch.setattr(module, "probe_confinement", lambda *_a, **_kw: dict(probe))


def test_every_state_is_distinct_and_actionable(fail_closed: None) -> None:
    describe = executor.describe_tool_state
    missing = {"available": False, "binary_path": None, "version": None}
    broken = {**ON_DISK, "available": False, "version": None}

    assert describe(SPEC, ON_DISK, confinement=SANDBOX_OK) == ("ready", None)

    state, detail = describe(SPEC, missing, confinement=SANDBOX_OK)
    assert state == "not_installed"
    assert detail is not None and "/usr/bin/file" in detail and "Install the file package" in detail
    # A missing binary stays "not installed" even when the sandbox is also down.
    assert describe(SPEC, missing, confinement=SANDBOX_DOWN)[0] == "not_installed"

    state, detail = describe(SPEC, broken, confinement=SANDBOX_DOWN)
    assert state == "sandbox_unavailable"
    assert detail is not None and "Installed" in detail and "bwrap binary not found" in detail

    assert describe(SPEC, broken, confinement=SANDBOX_OK)[0] == "probe_failed"
    # A stale positive version check never overrides a failed sandbox.
    assert describe(SPEC, ON_DISK, confinement=SANDBOX_DOWN)[0] == "sandbox_unavailable"


def test_host_execution_opt_in_never_unlocks_confined_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "_ALLOW_UNCONFINED", True)
    assert executor.can_launch_tool(TOOL_REGISTRY["file"], confinement_ok=False) is True
    assert executor.can_launch_tool(TOOL_REGISTRY["readelf"], confinement_ok=False) is False
    monkeypatch.setattr(executor, "_ALLOW_UNCONFINED", False)
    assert executor.can_launch_tool(TOOL_REGISTRY["file"], confinement_ok=False) is False


def test_every_registered_tool_names_the_package_to_install() -> None:
    assert len(offline_tools()) == 11
    assert all(spec.package_hint for spec in offline_tools())


def test_installed_tools_are_not_reported_missing_when_sandbox_is_down(
    member_client: tuple[TestClient, str], monkeypatch: pytest.MonkeyPatch, fail_closed: None,
) -> None:
    """Regression: v0.1.0 showed every installed tool as MISSING when only the sandbox was unavailable."""
    client, _ = member_client
    monkeypatch.setattr(ToolSpec, "resolve_binary", lambda self: self.binary_candidates[0])
    _set_sandbox(monkeypatch, SANDBOX_DOWN)

    items = client.get("/api/v1/tools").json()["items"]
    assert len(items) == 11
    for item in items:
        assert item["state"] == "sandbox_unavailable", item["tool_id"]
        assert item["available"] is False
        assert item["binary_path"]
        assert "sandbox is unavailable" in item["state_detail"]

    summary = client.get("/api/v1/dashboard/summary").json()
    assert summary["sandbox_active"] is False
    assert summary["counts"]["tools_available"] == 11
    assert summary["counts"]["tools_runnable"] == 0


def test_dashboard_counts_only_installed_tools_as_runnable(
    member_client: tuple[TestClient, str], monkeypatch: pytest.MonkeyPatch, fail_closed: None,
) -> None:
    client, _ = member_client
    monkeypatch.setattr(
        ToolSpec, "resolve_binary", lambda self: None if self.tool_id == "pdfid" else self.binary_candidates[0],
    )
    _set_sandbox(monkeypatch, SANDBOX_OK)
    summary = client.get("/api/v1/dashboard/summary").json()
    assert summary["sandbox_active"] is True
    assert summary["counts"]["tools_available"] == summary["counts"]["tools_runnable"] == 10
    assert summary["counts"]["tools_total"] == 11


def test_last_success_needs_a_succeeded_job_and_respects_ownership(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        jobs, "probe_tool_version", lambda *_a: {"available": False, "binary_path": None, "version": None},
    )
    earlier = datetime(2026, 1, 1, tzinfo=timezone.utc)
    later = earlier + timedelta(hours=1)
    with app.state.session_factory() as db:
        admin = db.scalar(select(User).where(User.username == "admin"))
        member = db.scalar(select(User).where(User.username == "member"))
        assert admin is not None and member is not None
        owned = {}
        for owner in (admin, member):
            challenge = Challenge(title=owner.username, slug=f"c-{uuid.uuid4().hex}", created_by=owner.id)
            db.add(challenge)
            db.flush()
            owned[owner.username] = challenge.id
        db.add_all([
            Job(challenge_id=owned["member"], tool_id="file", status="succeeded", finished_at=earlier),
            Job(challenge_id=owned["admin"], tool_id="file", status="succeeded", finished_at=later),
            Job(challenge_id=owned["admin"], tool_id="tshark", status="succeeded", finished_at=later),
            Job(challenge_id=owned["member"], tool_id="strings", status="failed", finished_at=later),
        ])
        db.commit()

        def seen(user: User) -> dict[str, datetime | None]:
            result = jobs.list_tools(user=user, settings=app.state.settings, db=db)
            return {item.tool_id: item.last_succeeded_at for item in result["items"]}  # type: ignore[attr-defined]

        as_member, as_admin = seen(member), seen(admin)
    assert as_member["file"] == earlier
    assert as_member["tshark"] is None, "another user's job history must not leak"
    assert as_member["strings"] is None, "a failed job is not evidence of success"
    assert as_admin["file"] == as_admin["tshark"] == later
