"""SQLAlchemy engine and session management."""

from __future__ import annotations

from collections.abc import Generator
import os
import threading
from pathlib import Path
from typing import Any
import uuid

from sqlalchemy import Connection, Engine, create_engine, event, inspect, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.logging import (
    apply_committed_challenge_regex_ops,
    release_custom_flag_pattern_reservation,
    register_custom_flag_regex,
)


def _enforce_sqlite_file_modes(sqlite_file: Path) -> None:
    uid = os.getuid()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{sqlite_file}{suffix}")
        if p.exists() and p.is_file():
            try:
                if p.stat().st_uid == uid:
                    os.chmod(p, 0o600)
            except OSError:
                pass


def build_engine(database_url: str) -> Engine:
    """Create SQLAlchemy engine with SQLite WAL/FK safety when applicable."""
    connect_args: dict[str, object] = {}
    sqlite_file: Path | None = None
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        if database_url.startswith("sqlite:///") and not database_url.endswith(":memory:"):
            sqlite_file = Path(database_url.removeprefix("sqlite:///"))
            sqlite_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not sqlite_file.exists():
                fd = os.open(sqlite_file, os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)

    engine = create_engine(database_url, connect_args=connect_args, future=True)

    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: object, _record: object) -> None:
            cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()
            if sqlite_file is not None:
                _enforce_sqlite_file_modes(sqlite_file)

        @event.listens_for(engine, "savepoint")
        def _ensure_outer_transaction(conn: Connection, _name: str | None) -> None:
            # In sqlite3 legacy transaction mode SAVEPOINT can be the first
            # statement. Its RELEASE would then silently commit the outer work.
            if not conn.connection.driver_connection.in_transaction:
                conn.exec_driver_sql("BEGIN")

        if sqlite_file is not None:
            @event.listens_for(engine, "commit")
            def _enforce_modes_on_commit(_conn: object) -> None:
                _enforce_sqlite_file_modes(sqlite_file)

    return engine


def queue_regex_refresh(session: Session, challenge_id: uuid.UUID) -> None:
    """Resolve owner, role, status and expression together at writer commit."""
    pending = session.info.setdefault("_pending_flag_regex_ops", {})
    pending[str(challenge_id)] = ("upsert", None, None, False)


def refresh_readonly_regex(session: Session, challenge_id: uuid.UUID) -> None:
    """Allow lazy cache healing only for an unchanged committed read generation."""
    refresh = session.info.get("_readonly_regex_refresh")
    if refresh and not (session.new or session.dirty or session.deleted
                        or session.info.get("_pending_flag_regex_ops")
                        or session.info.get("_dml_executed_in_tx")):
        refresh(session, challenge_id)


def _attach_challenge_regex_sync_hooks(factory: sessionmaker[Session]) -> None:
    """Sync process-local custom regex registry strictly with committed Challenge transitions."""
    from app.db.models import Challenge, User

    # Serialize the short publication window, never the SQLite writer wait.
    publication = threading.Lock()
    generation = 0

    @event.listens_for(factory, "after_begin")
    def _capture_generation(session: Session, transaction: Any, _conn: Any) -> None:
        if not transaction.nested:
            session.info["_regex_generation"] = generation
            session.info["_readonly_regex_refresh"] = _heal_committed_read

    def _heal_committed_read(session: Session, cid: uuid.UUID) -> None:
        pending = {str(cid): ("upsert", None, None, False)}
        _refresh_pending_rows(session, pending)
        with publication:
            if session.info.get("_regex_generation") != generation:
                return
            op, pattern, owner, admin = pending[str(cid)]
            if op == "upsert" and owner is not None:
                register_custom_flag_regex(
                    pattern, challenge_id=cid, owner_id=owner, is_admin=admin, enforce_limit=False,
                )
            else:
                apply_committed_challenge_regex_ops(pending)

    @event.listens_for(factory, "after_transaction_end")
    def _finish_transaction(session: Session, transaction: Any) -> None:
        if transaction.parent is None:
            # SAVEPOINT rollback must retain the outer IDs. Before publication
            # they are re-read from SQL, including any rolled-back changes.
            # Session.close() also ends the root without an after_rollback event.
            try:
                session.info.pop("_readonly_regex_refresh", None)
                session.info.pop("_regex_generation", None)
                _discard_challenge_regex_ops(session)
            finally:
                if session.info.pop("_publishing_regex", False):
                    publication.release()

    def _queue_owner_refresh(session: Session, owner_id: uuid.UUID | None = None) -> None:
        stmt = select(Challenge.id).where(Challenge.flag_format_regex.is_not(None))
        if owner_id is not None:
            stmt = stmt.where(Challenge.created_by == owner_id)
        with session.no_autoflush:
            for cid in session.scalars(stmt):
                queue_regex_refresh(session, cid)

    def _refresh_pending_rows(
        session: Session,
        pending: dict[str, tuple[str, str | None, str | None, bool]],
    ) -> None:
        """Recheck every affected ID, including tentative removals, from SQL.

        An old ORM instance may still say archived after a different writer
        reactivated the row. Its unrelated updates cannot determine membership.
        """
        ids = [uuid.UUID(cid) for cid in pending]
        with session.no_autoflush:
            for offset in range(0, len(ids), 500):
                batch = ids[offset : offset + 500]
                for cid in batch:
                    pending[str(cid)] = ("delete", None, None, False)
                rows = session.execute(
                    select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role)
                    .outerjoin(User, User.id == Challenge.created_by)
                    .where(
                        Challenge.id.in_(batch),
                        Challenge.status != "archived",
                        Challenge.flag_format_regex.is_not(None),
                    )
                )
                for cid, pattern, owner, role in rows:
                    if pattern and pattern.strip():
                        pending[str(cid)] = (
                            "upsert", pattern, str(owner) if owner is not None else None, role == "admin",
                        )

    @event.listens_for(factory, "do_orm_execute")
    def _track_non_orm_dml(orm_execute_state: Any) -> Any:
        if not (orm_execute_state.is_insert or orm_execute_state.is_update or orm_execute_state.is_delete):
            return None
        sess = orm_execute_state.session
        sess.info["_dml_executed_in_tx"] = True
        if sess.info.get("_in_reentrant_dml_sync"):
            return None
        sess.info["_in_reentrant_dml_sync"] = True
        try:
            res = orm_execute_state.invoke_statement()
            # Core DML does not populate session.dirty. Exclude authentication
            # counter writes and self-assignment touches from the refresh path.
            table = getattr(orm_execute_state.statement, "table", None)
            name = getattr(table, "name", None)
            if name in ("users", "challenges"):
                # Bound parameter names are arbitrary. Only skip writes with
                # a known assignment list containing no registry columns.
                assignments = getattr(orm_execute_state.statement, "_values", None)
                keys = {getattr(col, "key", col) for col in assignments or ()}
                relevant = {"role"} if name == "users" else {"status", "flag_format_regex", "created_by"}
                if orm_execute_state.is_delete or orm_execute_state.is_insert or not keys or keys & relevant:
                    _queue_owner_refresh(sess)
                    if name == "challenges":
                        from app.core.logging import registered_challenge_ids
                        for cid in registered_challenge_ids():
                            queue_regex_refresh(sess, cid)
            pending_now: dict[str, tuple[str, str | None, str | None, bool]] | None = (
                sess.info.get("_pending_flag_regex_ops")
            )
            if pending_now:
                _refresh_pending_rows(sess, pending_now)
            return res
        finally:
            sess.info.pop("_in_reentrant_dml_sync", None)

    @event.listens_for(factory, "after_flush")
    def _record_challenge_regex_ops(session: Session, _flush_context: Any) -> None:
        for obj in (*session.new, *session.dirty, *session.deleted):
            if isinstance(obj, Challenge):
                queue_regex_refresh(session, obj.id)
            elif isinstance(obj, User):
                if obj in session.deleted:
                    # ON DELETE SET NULL has already detached the former owner's rows.
                    _queue_owner_refresh(session)
                    session.info["_dml_executed_in_tx"] = True
                elif obj in session.dirty and inspect(obj).attrs.role.history.has_changes():
                    _queue_owner_refresh(session, obj.id)
                    session.info["_dml_executed_in_tx"] = True
        pending = session.info.get("_pending_flag_regex_ops")
        if pending:
            _refresh_pending_rows(session, pending)

    @event.listens_for(factory, "before_commit")
    def _refresh_challenge_regex_ops_before_commit(session: Session) -> None:
        if session.in_nested_transaction():
            return
        # Explicit flush ensures even a single unflushed role change is seen.
        session.flush()
        pending = session.info.get("_pending_flag_regex_ops")
        if pending:
            _refresh_pending_rows(session, pending)
            publication.acquire()
            session.info["_publishing_regex"] = True

    @event.listens_for(factory, "after_commit")
    def _apply_challenge_regex_ops(session: Session) -> None:
        nonlocal generation
        if session.in_nested_transaction():
            return
        if session.info.get("_publishing_regex"):
            generation += 1
        session.info.pop("_dml_executed_in_tx", None)
        rkey = session.info.pop("_flag_regex_reservation_key", None)
        compiled_cache: dict[str, Any] = session.info.pop("_compiled_flag_regex_cache", {})
        pending: dict[str, tuple[str, str | None, str | None, bool]] = session.info.pop(
            "_pending_flag_regex_ops", {}
        )
        apply_committed_challenge_regex_ops(
            pending,
            reservation_key=str(rkey) if rkey is not None else None,
            compiled_cache=compiled_cache,
        )

    def _discard_challenge_regex_ops(session: Session) -> None:
        session.info.pop("_dml_executed_in_tx", None)
        rkey = session.info.pop("_flag_regex_reservation_key", None)
        session.info.pop("_compiled_flag_regex_cache", None)
        session.info.pop("_pending_flag_regex_ops", None)
        if rkey is not None:
            release_custom_flag_pattern_reservation(str(rkey))


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Build session factory bound to an engine."""
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    _attach_challenge_regex_sync_hooks(factory)
    return factory


def get_db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a transactional database session."""
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
