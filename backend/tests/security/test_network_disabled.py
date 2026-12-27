"""Offline-only job policy. No real tool or target is used."""

from __future__ import annotations

import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from app.api.v1 import jobs
from app.config import Settings
from app.db.models import Challenge, ChallengeFile, Job, User
from app.jobs import backend
from app.schemas.jobs import JobCreateRequest
from runner import executor
from runner.registry.tools import TOOL_REGISTRY, ToolSpec
from runner.validators import validate_and_build_command


@pytest.mark.parametrize("field", ["worker_profile", "scope_id"])
def test_job_create_forbids_execution_overrides(field: str) -> None:
    with pytest.raises(ValidationError) as exc:
        JobCreateRequest.model_validate({"tool_id": "file", "file_id": uuid.uuid4(), field: "net"})
    assert exc.value.errors()[0]["type"] == "extra_forbidden"


def test_five_offline_builders_remain_available(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ToolSpec, "resolve_binary", lambda self: "/mock/" + self.tool_id)
    for tool_id in ("file", "strings", "exiftool", "binwalk", "tshark"):
        command = validate_and_build_command(tool_id)
        assert command.spec.worker_profile == "offline"
        assert "./target_artifact" in command.argv
        with pytest.raises(ValueError):
            validate_and_build_command(tool_id, {"worker_profile": "net"})


@pytest.mark.parametrize(
    "change",
    [
        {"worker_profile": "net"},
        {"worker_profile": "future"},
        {"tool_id": "other"},
        {"requires_file": False},
        {"param_model": TOOL_REGISTRY["strings"].param_model},
    ],
)
def test_invalid_registry_entries_cannot_submit_run_or_probe(
    change: dict, test_settings: Settings, monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = replace(TOOL_REGISTRY["file"], **change)
    monkeypatch.setitem(TOOL_REGISTRY, "file", spec)
    monkeypatch.setattr(ToolSpec, "resolve_binary", lambda self: pytest.fail("resolved blocked tool"))
    monkeypatch.setattr(executor, "execute_argv", lambda *a, **kw: pytest.fail("ran blocked tool"))
    with pytest.raises(ValueError):
        executor.run_tool_job(
            tool_id="file", params={}, blob_path=Path("unused"), workdir_base=test_settings.workdir_dir,
        )
    assert executor.probe_tool_version(spec, test_settings.workdir_dir)["available"] is False
    assert not test_settings.workdir_dir.exists()

    monkeypatch.setattr(jobs, "get_challenge_or_404", lambda *a: Challenge(status="new"))
    db = Mock()
    with pytest.raises(HTTPException) as exc:
        jobs.submit_job(
            uuid.uuid4(), JobCreateRequest(tool_id="file", file_id=uuid.uuid4()),
            request=Mock(), user=Mock(), db=db, backend=Mock(),
        )
    assert exc.value.status_code == 400
    db.add.assert_not_called()


def test_registry_and_probe_ignore_new_and_unregistered_specs(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_ids = set(TOOL_REGISTRY) - {"file"}
    original = TOOL_REGISTRY["file"]
    extra = replace(original, tool_id="new")
    monkeypatch.setitem(TOOL_REGISTRY, "new", extra)
    monkeypatch.setitem(TOOL_REGISTRY, "file", replace(original, worker_profile="net"))
    monkeypatch.setattr(ToolSpec, "resolve_binary", lambda self: pytest.fail("unexpected binary lookup"))
    with pytest.raises(ValueError):
        validate_and_build_command("new")
    for spec in (extra, original):
        assert executor.probe_tool_version(spec, test_settings.workdir_dir)["available"] is False
    probe = Mock(return_value={"available": False, "binary_path": None, "version": None})
    monkeypatch.setattr(jobs, "probe_tool_version", probe)
    db = Mock(execute=Mock(return_value=[]))
    result = jobs.list_tools(user=User(role="admin"), settings=test_settings, db=db)
    assert {item.tool_id for item in result["items"]} == expected_ids
    assert probe.call_count == len(expected_ids)
    with pytest.raises(HTTPException) as exc:
        jobs.list_all_jobs(status_filter=None, tool_id="file")
    assert exc.value.status_code == 400


@pytest.mark.parametrize("case", ["net", "unknown", "registry", "changed_before_claim"])
def test_persisted_profile_rejected_without_launch_or_rerun(
    app: FastAPI, case: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = app.state.session_factory
    with factory() as db:
        challenge = Challenge(title="Fixture", slug="fixture")
        db.add(challenge)
        db.flush()
        target = ChallengeFile(
            challenge_id=challenge.id, original_filename="fixture", storage_relpath="fixture",
            sha256="0" * 64, md5="0" * 32, sha1="0" * 40, size_bytes=0, detected_mime="text/plain",
        )
        db.add(target)
        db.flush()
        job = Job(
            challenge_id=challenge.id, file_id=target.id, tool_id="file",
            worker_profile=case if case in ("net", "unknown") else "offline",
        )
        db.add(job)
        db.commit()
        job_id = job.id

    if case == "registry":
        monkeypatch.setitem(TOOL_REGISTRY, "file", replace(TOOL_REGISTRY["file"], worker_profile="net"))

    def resolve(*args: object) -> Path:
        assert case == "changed_before_claim"
        with factory() as db:
            db.get(Job, job_id).worker_profile = "net"
            db.commit()
        return Path("unused")

    monkeypatch.setattr(backend, "resolve_blob_path", resolve)
    monkeypatch.setattr(backend, "run_tool_job", lambda **kw: pytest.fail("worker launched"))
    bus = backend.JobEventBus()
    events = bus.subscribe(str(job_id))
    backend.execute_persisted_job(
        job_id, session_factory=factory, settings=app.state.settings, event_bus=bus, cancel_flags={},
    )
    assert events.get_nowait() == {"type": "done", "status": "rejected", "exit_code": None}
    assert not bus.is_active(str(job_id))
    with factory() as db:
        rejected = db.get(Job, job_id)
        assert rejected.status == "rejected" and rejected.started_at is None
        assert rejected.finished_at is not None and "offline" in rejected.error_message
        monkeypatch.setattr(jobs, "get_challenge_or_404", lambda *a: Challenge(status="new"))
        monkeypatch.setattr(jobs, "submit_job", lambda *a, **kw: pytest.fail("job resubmitted"))
        with pytest.raises(HTTPException) as exc:
            jobs.rerun_job(job_id, request=Mock(), db=db, user=Mock(), backend=Mock())
        assert exc.value.status_code == 400

def test_disabled_spec_omitted_from_all_views(app, monkeypatch, tmp_path):
    from fastapi import Response
    from app.api.v1 import findings, forensics
    from app.db.models import User
    from engines.forensics import triage

    def resolve(spec):
        assert spec.worker_profile == "offline"
        return "/mock/" + spec.tool_id

    expected_ids = set(TOOL_REGISTRY) - {"exiftool"}
    monkeypatch.setattr(ToolSpec, "resolve_binary", resolve)
    monkeypatch.setitem(TOOL_REGISTRY, "exiftool", replace(TOOL_REGISTRY["exiftool"], worker_profile="net"))
    catalog = forensics.get_forensics_catalog(Response())
    assert set(catalog["tool_availability"]) == expected_ids
    with app.state.session_factory() as db:
        counts = findings.dashboard_summary(User(role="admin"), db)["counts"]
        assert counts["tools_available"] == counts["tools_total"] == len(expected_ids)
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"local sample")
    monkeypatch.setattr(triage, "run_tool_job", lambda **kw: pytest.fail("Unexpected launch"))
    report, _ = triage.inspect_forensics_overview(sample, sample.name, workdir_base=tmp_path)
    assert report["metadata"]["exiftool_available"] is False
