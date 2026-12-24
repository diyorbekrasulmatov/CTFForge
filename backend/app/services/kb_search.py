"""Full-text Knowledge Base search with SQLite FTS5, PostgreSQL fallback, and fail-closed flag redaction."""

from __future__ import annotations

import re
import sqlite3
import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.crypto import VaultCipher
from app.db.models import (
    Challenge,
    Finding,
    Note,
    SavedCommand,
    Technique,
    User,
    Writeup,
)
from app.reports.generator import ReportProtectionError, ReportRedactor
from app.schemas.kb import KBSearchHit, KBSearchResponse
from engines.forensics.redaction import redact_forensics_text

MAX_SEARCH_HITS = 50
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]{2,48}")


@dataclass(frozen=True)
class _CandidateDoc:
    entity_type: str
    entity_id: str
    challenge_id: str | None
    title: str
    body: str
    category: str | None


def _build_snippet(text: str, query_tokens: list[str], *, max_len: int = 220) -> str:
    compact = " ".join((text or "").split())
    if not compact:
        return ""
    lower = compact.lower()
    pos = -1
    for tok in query_tokens:
        idx = lower.find(tok.lower())
        if idx != -1:
            pos = idx
            break
    if pos == -1 or len(compact) <= max_len:
        return compact[:max_len] + ("..." if len(compact) > max_len else "")
    start = max(0, pos - 60)
    end = min(len(compact), start + max_len)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(compact) else ""
    return f"{prefix}{compact[start:end]}{suffix}"


def _scrub_for_challenge_fail_closed(
    db: Session,
    challenge: Challenge | None,
    cipher: VaultCipher,
    text: str,
    *,
    redactor_cache: dict[uuid.UUID, ReportRedactor | None],
) -> str | None:
    """Return scrubbed text, or None (fail-closed omit) if challenge flag protection fails."""
    if challenge is None:
        return redact_forensics_text(text) if text else ""
    if challenge.id not in redactor_cache:
        try:
            redactor_cache[challenge.id] = ReportRedactor(db, challenge, cipher)
        except ReportProtectionError:
            redactor_cache[challenge.id] = None
    redactor = redactor_cache[challenge.id]
    if redactor is None:
        return None
    if not text:
        return ""
    try:
        return redactor.redact(text)
    except ReportProtectionError:
        return None


def _rank_with_sqlite_fts5(docs: list[_CandidateDoc], raw_query: str) -> tuple[str, list[tuple[_CandidateDoc, float]]]:
    """Use an in-memory SQLite FTS5 virtual table over redacted authorized docs for BM25 ranking."""
    tokens = _FTS_TOKEN_RE.findall(raw_query)
    if not tokens:
        needle = raw_query.strip().lower()
        matched = [
            (doc, 1.0)
            for doc in docs
            if needle in doc.title.lower() or needle in doc.body.lower()
        ]
        return "sql_like", matched

    fts_query = " OR ".join(f'"{tok}"*' for tok in tokens[:8])
    try:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE kb_fts USING fts5(idx UNINDEXED, title, body, tokenize='unicode61')"
            )
            conn.executemany(
                "INSERT INTO kb_fts(idx, title, body) VALUES (?, ?, ?)",
                [(i, d.title, d.body) for i, d in enumerate(docs)],
            )
            rows = conn.execute(
                "SELECT idx, bm25(kb_fts, 2.0, 1.0) AS rank FROM kb_fts WHERE kb_fts MATCH ? ORDER BY rank ASC LIMIT ?",
                (fts_query, MAX_SEARCH_HITS + 1),
            ).fetchall()
            ranked: list[tuple[_CandidateDoc, float]] = []
            for idx, rank in rows:
                score = round(max(0.01, 1.0 / (1.0 + max(0.0, -float(rank)))), 4)
                ranked.append((docs[int(idx)], score))
            return "sqlite_fts5", ranked
        finally:
            conn.close()
    except sqlite3.Error:
        needle = raw_query.strip().lower()
        matched = [
            (doc, 1.0)
            for doc in docs
            if any(tok.lower() in doc.title.lower() or tok.lower() in doc.body.lower() for tok in tokens)
            or needle in doc.title.lower()
            or needle in doc.body.lower()
        ]
        return "sql_like", matched


def search_knowledge_base(
    db: Session,
    *,
    user: User,
    cipher: VaultCipher,
    query: str,
    scope: str = "all",
    limit: int = 25,
) -> KBSearchResponse:
    """Search authorized challenges, writeups, findings, notes, techniques, and saved commands."""
    clean_q = query.strip()
    bounded_limit = max(1, min(limit, MAX_SEARCH_HITS))
    if not clean_q:
        return KBSearchResponse(query="", engine="sqlite_fts5", total=0, truncated=False, items=[])

    ch_stmt = select(Challenge).order_by(Challenge.updated_at.desc()).limit(250)
    if user.role != "admin":
        ch_stmt = ch_stmt.where(Challenge.created_by == user.id)
    challenges = db.scalars(ch_stmt).all()
    ch_map = {ch.id: ch for ch in challenges}
    ch_ids = list(ch_map.keys())
    redactor_cache: dict[uuid.UUID, ReportRedactor | None] = {}

    docs: list[_CandidateDoc] = []

    if scope in ("all", "challenges"):
        for ch in challenges:
            safe_title = _scrub_for_challenge_fail_closed(db, ch, cipher, ch.title, redactor_cache=redactor_cache)
            raw_body = f"{ch.description or ''}\n{ch.event_name or ''}".strip()
            safe_desc = _scrub_for_challenge_fail_closed(db, ch, cipher, raw_body, redactor_cache=redactor_cache)
            if safe_title is None or safe_desc is None:
                continue
            docs.append(
                _CandidateDoc(
                    entity_type="challenge",
                    entity_id=str(ch.id),
                    challenge_id=str(ch.id),
                    title=safe_title,
                    body=safe_desc,
                    category=ch.category,
                )
            )

    if scope in ("all", "writeups") and ch_ids:
        latest_subq = (
            select(Writeup.challenge_id, func.max(Writeup.version).label("max_ver"))
            .where(Writeup.challenge_id.in_(ch_ids))
            .group_by(Writeup.challenge_id)
            .subquery()
        )
        writeups = db.scalars(
            select(Writeup)
            .join(
                latest_subq,
                (Writeup.challenge_id == latest_subq.c.challenge_id)
                & (Writeup.version == latest_subq.c.max_ver),
            )
            .limit(200)
        ).all()
        for wu in writeups:
            ch = ch_map.get(wu.challenge_id)
            safe_title = _scrub_for_challenge_fail_closed(db, ch, cipher, wu.title, redactor_cache=redactor_cache)
            safe_body = _scrub_for_challenge_fail_closed(
                db,
                ch,
                cipher,
                f"{wu.content_markdown or ''}\n{wu.lessons_learned or ''}",
                redactor_cache=redactor_cache,
            )
            if safe_title is None or safe_body is None:
                continue
            docs.append(
                _CandidateDoc(
                    entity_type="writeup",
                    entity_id=str(wu.id),
                    challenge_id=str(wu.challenge_id),
                    title=safe_title,
                    body=safe_body,
                    category=ch.category if ch else None,
                )
            )

    if scope in ("all", "findings") and ch_ids:
        findings = db.scalars(
            select(Finding)
            .where(Finding.challenge_id.in_(ch_ids))
            .order_by(Finding.updated_at.desc())
            .limit(300)
        ).all()
        for f in findings:
            ch = ch_map.get(f.challenge_id)
            safe_title = _scrub_for_challenge_fail_closed(db, ch, cipher, f.title, redactor_cache=redactor_cache)
            safe_body = _scrub_for_challenge_fail_closed(db, ch, cipher, f.content, redactor_cache=redactor_cache)
            if safe_title is None or safe_body is None:
                continue
            docs.append(
                _CandidateDoc(
                    entity_type="finding",
                    entity_id=str(f.id),
                    challenge_id=str(f.challenge_id),
                    title=safe_title,
                    body=safe_body,
                    category=f.category,
                )
            )

    if scope in ("all", "notes") and ch_ids:
        notes = db.scalars(
            select(Note)
            .where(Note.challenge_id.in_(ch_ids))
            .order_by(Note.updated_at.desc())
            .limit(300)
        ).all()
        for n in notes:
            ch = ch_map.get(n.challenge_id)
            safe_title = _scrub_for_challenge_fail_closed(db, ch, cipher, n.title, redactor_cache=redactor_cache)
            safe_body = _scrub_for_challenge_fail_closed(
                db, ch, cipher, n.content_markdown, redactor_cache=redactor_cache
            )
            if safe_title is None or safe_body is None:
                continue
            docs.append(
                _CandidateDoc(
                    entity_type="note",
                    entity_id=str(n.id),
                    challenge_id=str(n.challenge_id),
                    title=safe_title,
                    body=safe_body,
                    category=ch.category if ch else None,
                )
            )

    if scope in ("all", "techniques"):
        tech_stmt = select(Technique).order_by(Technique.name.asc()).limit(200)
        if user.role != "admin":
            tech_stmt = tech_stmt.where(Technique.created_by == user.id)
        techniques = db.scalars(tech_stmt).all()
        for tech in techniques:
            ind_str = " ".join(str(x) for x in (tech.indicators_json or []))
            docs.append(
                _CandidateDoc(
                    entity_type="technique",
                    entity_id=str(tech.id),
                    challenge_id=None,
                    title=redact_forensics_text(tech.name),
                    body=redact_forensics_text(f"{tech.description}\n{ind_str}"),
                    category=tech.category,
                )
            )

    if scope in ("all", "commands"):
        cmd_stmt = select(SavedCommand).order_by(SavedCommand.created_at.desc()).limit(200)
        if user.role != "admin":
            cmd_stmt = cmd_stmt.where(SavedCommand.created_by == user.id)
        commands = db.scalars(cmd_stmt).all()
        for cmd in commands:
            tags_str = " ".join(str(t) for t in (cmd.tags_json or []))
            docs.append(
                _CandidateDoc(
                    entity_type="command",
                    entity_id=str(cmd.id),
                    challenge_id=None,
                    title=redact_forensics_text(cmd.name),
                    body=redact_forensics_text(f"{cmd.tool_id} {cmd.description} {tags_str}"),
                    category=cmd.tool_id,
                )
            )

    engine_name, ranked = _rank_with_sqlite_fts5(docs, clean_q)
    tokens = _FTS_TOKEN_RE.findall(clean_q) or [clean_q]
    truncated = len(ranked) > bounded_limit
    top = ranked[:bounded_limit]
    items = [
        KBSearchHit(
            entity_type=doc.entity_type,  # type: ignore[arg-type]
            entity_id=doc.entity_id,
            challenge_id=doc.challenge_id,
            title=doc.title,
            snippet=_build_snippet(doc.body, tokens),
            category=doc.category,
            score=score,
        )
        for doc, score in top
    ]
    return KBSearchResponse(
        query=clean_q,
        engine=engine_name,  # type: ignore[arg-type]
        total=len(items),
        truncated=truncated,
        items=items,
    )
