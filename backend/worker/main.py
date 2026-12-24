"""RQ offline worker entrypoint."""

from __future__ import annotations

import threading
import uuid
import warnings

from redis import Redis
from rq import Worker
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from runner.executor import set_host_execution_policy
from app.config import get_settings
from app.core.logging import configure_logging, reconcile_custom_flag_regexes
from app.db.models import Challenge, User
from app.db.session import build_engine, build_session_factory
from app.jobs.backend import JobEventBus, execute_persisted_job

_RQ_WORKER_WARNING = (
    "Unsupported runtime configuration: CTFForge RQ worker (worker.main) is not verified "
    "for multi-process deployments; live cross-process SSE EventBus sync and distributed "
    "custom-regex synchronization are not verified in container integration tests."
)


def _poll_redis_cancel(
    redis_conn: Redis,
    cancel_key: str,
    cancel_ev: threading.Event,
    stop_ev: threading.Event,
    interval_seconds: float = 0.5,
) -> None:
    """Poll Redis mid-flight for active cancellation signals until job completion."""
    while not stop_ev.wait(interval_seconds):
        try:
            if redis_conn.get(cancel_key):
                cancel_ev.set()
                return
        except Exception:
            # Fail safe without crashing the worker thread; retry on next tick.
            continue


def run_job_task(job_id_str: str) -> None:
    """Execute one persisted job in the RQ worker process."""
    job_uuid = uuid.UUID(job_id_str)
    job_key = str(job_uuid)
    settings = get_settings()
    logger = configure_logging()
    set_host_execution_policy(settings.allow_host_execution)
    warnings.warn(_RQ_WORKER_WARNING, RuntimeWarning, stacklevel=2)
    logger.warning(_RQ_WORKER_WARNING)

    engine = build_engine(settings.database_url)
    redis_conn: Redis | None = None
    stop_poll = threading.Event()
    poller: threading.Thread | None = None
    try:
        session_factory = build_session_factory(engine)
        try:
            with session_factory() as db:
                active_rows = db.execute(
                    select(
                        Challenge.id,
                        Challenge.flag_format_regex,
                        Challenge.created_by,
                        User.role == "admin",
                    )
                    .outerjoin(User, User.id == Challenge.created_by)
                    .where(
                        Challenge.status != "archived",
                        Challenge.flag_format_regex.is_not(None),
                    )
                    .order_by(Challenge.created_at.asc(), Challenge.id.asc())
                ).all()
                reconcile_custom_flag_regexes(active_rows)
        except SQLAlchemyError:
            pass

        redis_conn = Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
        )
        cancel_key = f"ctfforge:cancel:{job_key}"
        cancel_ev = threading.Event()
        try:
            if redis_conn.get(cancel_key):
                cancel_ev.set()
        except Exception:
            pass

        if not cancel_ev.is_set():
            poller = threading.Thread(
                target=_poll_redis_cancel,
                args=(redis_conn, cancel_key, cancel_ev, stop_poll),
                daemon=True,
            )
            poller.start()

        execute_persisted_job(
            job_uuid,
            session_factory=session_factory,
            settings=settings,
            event_bus=JobEventBus(),
            cancel_flags={job_key: cancel_ev},
        )
    finally:
        stop_poll.set()
        if poller is not None:
            poller.join(timeout=2.0)
        if redis_conn is not None:
            try:
                redis_conn.close()
            except Exception:
                pass
        engine.dispose()


def main() -> None:
    settings = get_settings()
    logger = configure_logging()
    warnings.warn(_RQ_WORKER_WARNING, RuntimeWarning, stacklevel=2)
    logger.warning(_RQ_WORKER_WARNING)
    redis_conn = Redis.from_url(settings.redis_url)
    worker = Worker(["offline"], connection=redis_conn)
    worker.work()


if __name__ == "__main__":
    main()
