"""R11.3 deterministic cancellation and registry publication boundaries."""

import io
import threading
import uuid
from unittest.mock import Mock

import pytest
from sqlalchemy import bindparam, event, select, update

from app.core import logging as registry
from app.db.models import Challenge, ChallengeFile, Job, JobArtifact, User
from app.jobs import backend
from app.services.challenges import get_challenge_or_404
from runner import executor
from runner.limits import ResourceLimits


def test_prelaunch_and_fast_exit_cancel(tmp_path, monkeypatch):
    proc = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), returncode=0)
    proc.poll.return_value = 0
    spawn = Mock(return_value=proc)
    monkeypatch.setattr(executor.subprocess, "Popen", spawn)
    result = executor.execute_argv(["file"], cwd=tmp_path, limits=ResourceLimits(), cancel_check=lambda: True)
    spawn.assert_not_called()
    assert result.status == "cancelled"
    result = executor.execute_argv(["file"], cwd=tmp_path, limits=ResourceLimits(), cancel_check=lambda: spawn.called)
    assert result.status == "cancelled"
    copy = Mock()
    monkeypatch.setattr(executor.shutil, "copyfile", copy)
    result = executor.run_tool_job(tool_id="file", params={}, blob_path=tmp_path / "absent",
                                   workdir_base=tmp_path / "work", cancel_check=lambda: True)
    assert result.status == "cancelled"
    copy.assert_not_called()


def test_sync_shutdown_requires_explicit_restart(app):
    worker = app.state.job_backend
    worker.shutdown(wait=True)
    with pytest.raises(backend.JobBackendShutdownError):
        worker.enqueue(uuid.uuid4())
    assert worker._shutdown_event.is_set()
    worker.ensure_started()
    assert not worker._shutdown_event.is_set()


@pytest.mark.parametrize("phase", ["exit", "before_commit"])
def test_shutdown_before_persistence(app, monkeypatch, phase):
    worker = app.state.job_backend
    with app.state.session_factory() as db:
        ch = Challenge(title="test", slug="test")
        db.add(ch)
        db.flush()
        cf = ChallengeFile(challenge_id=ch.id, original_filename="demo", sha256="a"*64,
                           md5="a"*32, sha1="a"*40, size_bytes=0, detected_mime="text/plain",
                           storage_relpath="aa/" + "a"*64)
        db.add(cf)
        db.flush()
        job = Job(challenge_id=ch.id, file_id=cf.id, tool_id="file")
        db.add(job)
        db.commit()

    def completed(**kwargs):
        if phase == "exit":
            worker.shutdown(wait=False)
        else:
            event.listen(app.state.session_factory, "before_commit",
                         lambda _: worker.shutdown(wait=False), once=True)
        return executor.ExecutionResult("succeeded", 0, "withheld\n", "", False)

    monkeypatch.setattr(backend, "resolve_blob_path", lambda *_: app.state.settings.storage_dir)
    monkeypatch.setattr(backend, "run_tool_job", completed)
    worker.enqueue(job.id)
    with app.state.session_factory() as db:
        persisted = db.get(Job, job.id)
        assert persisted.status == "cancelled"
        assert not persisted.stdout_preview
        assert db.scalar(select(JobArtifact.id)) is None
    assert not worker._cancel_flags
    assert not list(app.state.settings.storage_dir.glob("??/" + "?" * 64))


def test_stale_reader_cannot_revive_archived_entry(app):
    sf = app.state.session_factory
    registry.clear_custom_flag_regexes()
    try:
        with sf() as stale:
            owner = stale.scalar(select(User).where(User.role == "member"))
            ch = Challenge(title="local", slug="local", created_by=owner.id, flag_format_regex="DEMO_[0-9]{4}")
            stale.add(ch)
            stale.commit()
            assert registry.get_registered_user_pattern_count(owner.id) == 1
            with sf() as other:
                other.get(Challenge, ch.id).status = "archived"
                other.commit()
            assert registry.get_registered_user_pattern_count(owner.id) == 0
            get_challenge_or_404(stale, ch.id, owner)
            assert registry.get_registered_user_pattern_count(owner.id) == 0
    finally:
        registry.clear_custom_flag_regexes()


@pytest.mark.parametrize("core", [False, True])
def test_standalone_owner_role_and_delete(app, core):
    sf = app.state.session_factory
    registry.clear_custom_flag_regexes()
    try:
        with sf() as db:
            owner = db.scalar(select(User).where(User.role == "member"))
            db.add(Challenge(title="role", slug="role", created_by=owner.id, flag_format_regex="ROLE_[0-9]{4}"))
            db.commit()
        with sf() as db:
            if core:
                db.execute(update(User).where(User.id == owner.id).values(role="admin"))
            else:
                db.get(User, owner.id).role = "admin"
            db.commit()
        with sf() as db:
            db.delete(db.get(User, owner.id))
            db.commit()
        assert registry.get_registered_user_pattern_count(owner.id) == 0
        assert registry.get_registered_custom_flag_pattern_count() == 1
    finally:
        registry.clear_custom_flag_regexes()


def test_start_shutdown_serialize_during_retirement(app, monkeypatch):
    worker = backend.InlineJobBackend(session_factory=app.state.session_factory,
                                      settings=app.state.settings, event_bus=backend.JobEventBus(),
                                      sync_mode=False)
    retiring = worker._executor
    worker.shutdown(wait=False)
    entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
    original = retiring.shutdown

    def delayed(**kwargs):
        entered.set()
        assert release.wait(5)
        original(**kwargs)

    monkeypatch.setattr(retiring, "shutdown", delayed)
    start = threading.Thread(target=worker.ensure_started)
    stop = threading.Thread(target=lambda: (worker.shutdown(), stopped.set()))
    start.start()
    assert entered.wait(5)
    stop.start()
    try:
        assert not stopped.wait(0.05)
    finally:
        release.set()
        start.join(5)
        stop.join(5)
    assert stopped.is_set() and worker._shutdown
    assert worker._executor is None and not worker._retiring_executors


def test_named_bind_dml_synchronizes_without_orm_flush(app):
    sf = app.state.session_factory
    registry.clear_custom_flag_regexes()
    try:
        with sf() as db:
            ch = Challenge(title="named", slug="named", flag_format_regex="TEST_[0-9]{4}")
            db.add(ch)
            db.commit()
            assert registry.get_registered_custom_flag_pattern_count() == 1
            change = update(Challenge.__table__).where(Challenge.id == ch.id).values(status=bindparam("state"))
            db.execute(change, {"state": "archived"})
            db.rollback()
            assert registry.get_registered_custom_flag_pattern_count() == 1
            db.execute(change, {"state": "archived"})
            db.commit()
            assert registry.get_registered_custom_flag_pattern_count() == 0
    finally:
        registry.clear_custom_flag_regexes()


def test_guard_covers_spawn(tmp_path, monkeypatch):
    lock = threading.Lock()

    def spawn(*args, **kwargs):
        assert lock.locked()
        proc = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), returncode=0)
        proc.poll.return_value = 0
        return proc

    monkeypatch.setattr(executor.subprocess, "Popen", spawn)
    result = executor.execute_argv(["file"], cwd=tmp_path, limits=ResourceLimits(),
                                   launch_lock=lock, cancel_check=lambda: False)
    assert result.status == "succeeded" and not lock.locked()


def test_stale_archived_instance_cannot_evict_reactivated_rule(app):
    factory = app.state.session_factory
    registry.clear_custom_flag_regexes()
    try:
        with factory() as stale:
            ch = Challenge(title="before", slug="before", status="archived",
                           flag_format_regex="DEMO_[0-9]{4}")
            stale.add(ch)
            stale.commit()
            with factory() as current:
                current.get(Challenge, ch.id).status = "new"
                current.commit()
            assert registry.get_registered_custom_flag_pattern_count() == 1
            stale.get(Challenge, ch.id).title = "after"
            stale.commit()
            assert registry.get_registered_custom_flag_pattern_count() == 1
            with factory() as current:
                assert current.get(Challenge, ch.id).status == "new"
                assert current.get(Challenge, ch.id).title == "after"
    finally:
        registry.clear_custom_flag_regexes()


def test_core_insert_publishes_only_on_commit(app):
    registry.clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            stmt = Challenge.__table__.insert().values(
                title="core", slug="core", flag_format_regex="CORE_[0-9]{4}"
            )
            db.execute(stmt)
            assert registry.get_registered_custom_flag_pattern_count() == 0
            db.rollback()
            assert registry.get_registered_custom_flag_pattern_count() == 0
            db.execute(stmt)
            db.commit()
            assert registry.get_registered_custom_flag_pattern_count() == 1
    finally:
        registry.clear_custom_flag_regexes()


def test_app_lifespan_tolerates_backend_without_worker_shutdown(app):
    import asyncio
    from types import SimpleNamespace

    # External backends need not own a local pool. Exercise the optional
    # lifecycle API without opening a client socket or contacting Redis.
    app.state.job_backend = SimpleNamespace()

    async def run():
        async with app.router.lifespan_context(app):
            assert app.state.orphaned_jobs_reconciled

    asyncio.run(run())
    assert not app.state.orphaned_jobs_reconciled
