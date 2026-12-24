"""Markdown writeup and challenge investigation report exporter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import uuid

from sqlalchemy import inspect, select
from sqlalchemy.orm import Session, selectinload

from app.core.crypto import VaultCipher, mask_flag
from app.uploads.storage import redact_artifact_filename
from engines.flags import build_flag_patterns, redact_flags_in_text, with_legacy_masks
from app.db.models import (
    AIConsent,
    AIConversation,
    Challenge,
    ChallengeFile,
    ChallengeTag,
    Finding,
    Flag,
    Job,
    Note,
    Tag,
    TimelineEvent,
    Writeup,
)

_MAX_CONFIRMED = 1024
_MAX_SPANS = 4096
_REDACTED = "***REDACTED***"


class ReportProtectionError(Exception):
    """The report cannot be checked against all confirmed values."""


@dataclass(frozen=True, repr=False)
class ReportScope:
    """Inputs that authorize an explicit disclosure, captured before rendering."""

    owner: uuid.UUID | None
    status: str
    rule: str | None
    confirmations: frozenset[tuple[uuid.UUID, str]]

    @staticmethod
    def unchanged(db: Session, scopes: dict[uuid.UUID, ReportScope]) -> bool:
        """Compare under the writer without decrypting or rendering again."""
        ids = list(scopes)
        for start in range(0, len(ids), 250):
            batch = ids[start:start + 250]
            current = db.execute(
                select(Challenge.id, Challenge.created_by, Challenge.status, Challenge.flag_format_regex)
                .where(Challenge.id.in_(batch))
            ).all()
            if len(current) != len(batch):
                return False
            for cid, owner, state, rule in current:
                scope = scopes[cid]
                if (owner, state, rule) != (scope.owner, scope.status, scope.rule):
                    return False
            expected = {(cid, fid, enc) for cid in batch for fid, enc in scopes[cid].confirmations}
            actual = db.execute(
                select(Flag.challenge_id, Flag.id, Flag.value_encrypted)
                .where(Flag.challenge_id.in_(batch), Flag.status == "confirmed")
                .limit(len(expected) + 1)
            )
            if set(actual) != expected:
                return False
        return True


_STRUCT_LIMIT_NOTICE = "[structure truncated at safety limit]"


def _alloc_unique_key(
    target: dict[Any, Any],
    clean_k: Any,
    collision_next: dict[str, int],
) -> Any:
    if clean_k not in target:
        return clean_k
    base = str(clean_k)
    idx = collision_next.get(base, 2)
    candidate = f"{base} ({idx})"
    while candidate in target:
        idx += 1
        candidate = f"{base} ({idx})"
    collision_next[base] = idx + 1
    return candidate


class ReportRedactor:
    """Keep decrypted literals local to one report, outside Python's regex cache."""

    def __init__(self, db: Session, challenge: Challenge, cipher: VaultCipher) -> None:
        rows = db.scalars(
            select(Flag)
            .where(Flag.challenge_id == challenge.id, Flag.status == "confirmed")
            .order_by(Flag.created_at.asc(), Flag.id.asc())
            .limit(_MAX_CONFIRMED + 1)
        ).all()
        if len(rows) > _MAX_CONFIRMED:
            raise ReportProtectionError
        self.scope = ReportScope(
            challenge.created_by, challenge.status, challenge.flag_format_regex,
            frozenset((row.id, row.value_encrypted) for row in rows),
        )
        try:
            self.confirmed = tuple(cipher.decrypt(row.value_encrypted).strip() for row in rows)
        except Exception:
            raise ReportProtectionError from None
        if any(not value for value in self.confirmed):
            raise ReportProtectionError
        # Legacy masks may retain a dynamic prefix that is no longer safe.
        self.first_mask = mask_flag(self.confirmed[0]) if self.confirmed else None
        self.custom_regex = challenge.flag_format_regex
        self._remaining_scan = 64 * 1024 * 1024

    def redact(self, text: str) -> str:
        if not text:
            return text
        self._remaining_scan -= len(text) * len(self.confirmed)
        if self._remaining_scan < 0:
            return _REDACTED

        # Include overlapping literal occurrences. Replacing them sequentially
        # can destroy an enclosing custom match and disclose its remaining text.
        spans: list[tuple[int, int]] = []
        for value in self.confirmed:
            start = text.find(value)
            while start >= 0:
                spans.append((start, start + len(value)))
                if len(spans) > _MAX_SPANS:
                    return _REDACTED
                start = text.find(value, start + 1)
        if not spans:
            return redact_flags_in_text(text, custom_regex=self.custom_regex)
        patterns = with_legacy_masks(text, build_flag_patterns(self.custom_regex))
        for pattern in patterns:
            for match in pattern.finditer(text):
                spans.append(match.span())
                if len(spans) > _MAX_SPANS:
                    return _REDACTED
        pieces: list[str] = []
        cursor = 0
        for start, end in sorted(spans):
            if start >= cursor:
                pieces.extend((text[cursor:start], _REDACTED))
            cursor = max(end, cursor)
        pieces.append(text[cursor:])
        return "".join(pieces)

    def redact_structure(
        self,
        obj: Any,
        *,
        max_depth: int = 32,
        max_nodes: int = 50_000,
    ) -> Any:
        """Recursively redact confirmed and pattern-matched flag literals within JSON-like structures."""
        visited = 0
        limit_nodes = max(1, int(max_nodes))

        def _walk(val: Any, depth: int) -> Any:
            nonlocal visited
            if visited >= limit_nodes or depth > max_depth:
                return _STRUCT_LIMIT_NOTICE
            visited += 1
            if isinstance(val, str):
                return self.redact(val)
            if isinstance(val, dict):
                if val and depth >= max_depth:
                    return _STRUCT_LIMIT_NOTICE
                out: dict[Any, Any] = {}
                collision_next: dict[str, int] = {}
                for k, v in val.items():
                    if visited >= limit_nodes or (visited + 1 >= limit_nodes):
                        trunc_k = _alloc_unique_key(out, "__truncated__", collision_next)
                        out[trunc_k] = _STRUCT_LIMIT_NOTICE
                        break
                    visited += 1
                    if isinstance(k, str):
                        clean_k: Any = self.redact(k)
                    elif k is None or isinstance(k, (bool, int, float)):
                        clean_k = k
                    else:
                        clean_k = self.redact(str(k))
                    unique_k = _alloc_unique_key(out, clean_k, collision_next)
                    out[unique_k] = _walk(v, depth + 1)
                return out
            if isinstance(val, (list, tuple)):
                if val and depth >= max_depth:
                    return _STRUCT_LIMIT_NOTICE
                out_list: list[Any] = []
                for item in val:
                    if visited >= limit_nodes:
                        out_list.append(_STRUCT_LIMIT_NOTICE)
                        break
                    out_list.append(_walk(item, depth + 1))
                return out_list
            return val

        return _walk(obj, 0)


def _assistant_usage(db: Session, challenge_id: uuid.UUID) -> str:
    if not inspect(db.connection()).has_table(AIConsent.__tablename__):
        return "Assistant usage records are unavailable in this database revision."
    authorized = db.scalar(select(
        select(AIConsent.id).join(AIConversation).where(
            AIConversation.challenge_id == challenge_id, AIConsent.consumed_at.is_not(None)
        ).exists()
    ))
    if authorized:
        return "An assistant request was authorized for this challenge."
    return "No authorized assistant request recorded for this challenge."


def build_challenge_markdown(
    db: Session,
    *,
    challenge: Challenge,
    cipher: VaultCipher,
    include_flag: bool = False,
    lessons_learned_override: str | None = None,
    redactor: ReportRedactor | None = None,
) -> str:
    """Render a deterministic Markdown writeup report for a challenge.

    Plaintext flags are excluded by default unless ``include_flag=True`` is explicitly requested.
    """
    protection = redactor or ReportRedactor(db, challenge, cipher)
    tags = list(
        db.scalars(
            select(Tag.name)
            .join(ChallengeTag, ChallengeTag.tag_id == Tag.id)
            .where(ChallengeTag.challenge_id == challenge.id)
            .order_by(Tag.name.asc())
        ).all()
    )
    files = list(
        db.scalars(
            select(ChallengeFile)
            .where(ChallengeFile.challenge_id == challenge.id)
            .order_by(ChallengeFile.created_at.asc())
        ).all()
    )
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.challenge_id == challenge.id)
            .order_by(Finding.created_at.asc())
        ).all()
    )
    notes = list(
        db.scalars(
            select(Note)
            .where(Note.challenge_id == challenge.id)
            .order_by(Note.pinned.desc(), Note.created_at.asc())
        ).all()
    )
    jobs = list(
        db.scalars(
            select(Job)
            .options(selectinload(Job.artifacts))
            .where(Job.challenge_id == challenge.id)
            .order_by(Job.created_at.asc())
        ).all()
    )
    timeline = list(
        db.scalars(
            select(TimelineEvent)
            .where(TimelineEvent.challenge_id == challenge.id)
            .order_by(TimelineEvent.created_at.asc())
        ).all()
    )
    writeup = db.scalar(
        select(Writeup)
        .where(Writeup.challenge_id == challenge.id)
        .order_by(Writeup.version.desc())
    )

    def _export_text(raw_text: str) -> str:
        return raw_text if include_flag else protection.redact(raw_text)

    def _export_filename(name: str) -> str:
        if include_flag:
            return name
        # Check literals before filename normalization can change punctuation,
        # then apply storage's legacy filename policy and check the display name.
        original = protection.redact(name) if protection.confirmed else name
        safe = redact_artifact_filename(original, custom_regex=challenge.flag_format_regex)
        return _export_text(safe)

    lines: list[str] = [
        f"# {_export_text(challenge.title)}",
        "",
        "## Challenge Metadata",
        f"- **Category:** {challenge.category}",
        f"- **Difficulty:** {challenge.difficulty}",
        f"- **Status:** {challenge.status}",
        f"- **Points:** {challenge.points if challenge.points is not None else 'N/A'}",
        f"- **Event:** {_export_text(challenge.event_name) if challenge.event_name else 'N/A'}",
        f"- **Tags:** {', '.join(_export_text(t) for t in tags) if tags else 'None'}",
        "",
        "### Description",
        _export_text(challenge.description) or "_No description recorded._",
        "",
    ]

    if challenge.remote_info:
        lines.extend(["### Remote Connection Reference", f"`{_export_text(challenge.remote_info)}`", ""])

    lines.append("## Uploaded Artifacts & Hashes")
    if not files:
        lines.append("_No files uploaded._\n")
    else:
        for f in files:
            lines.extend(
                [
                    f"- **{_export_filename(f.original_filename)}** ({f.size_bytes} bytes, `{f.detected_mime}`)",
                    f"  - MD5: `{f.md5}`",
                    f"  - SHA1: `{f.sha1}`",
                    f"  - SHA256: `{f.sha256}`",
                ]
            )
        lines.append("")

    lines.append("## Investigation Timeline")
    if not timeline:
        lines.append("_No timeline events recorded._\n")
    else:
        for ev in timeline:
            ts = ev.created_at.isoformat() if hasattr(ev.created_at, "isoformat") else str(ev.created_at)
            summary = _export_text(ev.summary)
            lines.append(f"- `{ts}` **[{ev.event_type}]** {summary}")
        lines.append("")

    lines.append("## Findings")
    if not findings:
        lines.append("_No findings recorded._\n")
    else:
        for idx, fd in enumerate(findings, 1):
            lines.extend(
                [
                    f"### {idx}. {_export_text(fd.title)} (`{fd.severity}` / `{fd.confidence}`)",
                    _export_text(fd.content) or "_No details._",
                    "",
                ]
            )

    if notes:
        lines.append("## Investigation Notes")
        for n in notes:
            lines.extend([f"### {_export_text(n.title)}", _export_text(n.content_markdown), ""])

    lines.append("## Executed Tools, Commands & Artifacts")
    if not jobs:
        lines.append("_No background tool jobs executed._\n")
    else:
        for j in jobs:
            lines.extend(
                [
                    f"- **{j.tool_id}** — status: `{j.status}`, exit_code: `{j.exit_code}`",
                    f"  - Command: `{_export_text(j.equivalent_cli)}`",
                ]
            )
            for art in j.artifacts:
                lines.append(
                    f"  - Artifact `{_export_filename(art.name)}` ({art.artifact_type}, {art.size_bytes} B, sha256=`{art.sha256[:16]}...`)"
                )
        lines.append("")

    lines.extend(
        [
            "## AI Usage",
            f"_{_export_text(_assistant_usage(db, challenge.id))}_",
            "",
            "## Final Solution",
        ]
    )
    if writeup and writeup.title.strip():
        lines.extend(
            [
                f"### {_export_text(writeup.title.strip())} (v{writeup.version})",
                "",
            ]
        )
    lines.extend(
        [
            _export_text(writeup.content_markdown)
            if (writeup and writeup.content_markdown.strip())
            else "_No final writeup narrative recorded yet._",
            "",
        ]
    )

    lessons = (
        lessons_learned_override
        if lessons_learned_override is not None
        else (writeup.lessons_learned if writeup else "")
    )
    lines.extend(
        [
            "## Lessons Learned",
            _export_text(lessons.strip()) or "_No lessons learned recorded._",
            "",
            "## Flag Verification",
        ]
    )

    if not include_flag:
        if protection.first_mask:
            lines.append(
                f"_Confirmed flag present ({_export_text(protection.first_mask)}); plaintext omitted by default._"
            )
        else:
            lines.append("_No confirmed flag exported (flags excluded by default)._")
    else:
        if protection.confirmed:
            for decrypted in protection.confirmed:
                lines.append(f"- Confirmed Flag: `{decrypted}`")
        else:
            lines.append("_No confirmed flags stored for this challenge._")

    lines.append("")
    return "\n".join(lines)
