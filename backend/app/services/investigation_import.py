"""Clean-room Cyber-Workbench investigation bundle validator and atomic importer."""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import VaultCipher, mask_flag
from app.db.models import Challenge, ChallengeTechnique, Finding, Flag, Note, Technique
from app.reports.generator import ReportRedactor
from engines.crypto.recipes_io import RecipeImportError, load_json_unique
from engines.flags import (
    compile_safe_flag_regex,
    extract_custom_literal_prefixes,
    redact_flags_in_structure,
)
from engines.forensics.redaction import redact_forensics_text

MAX_INVESTIGATION_BUNDLE_BYTES = 2_097_152  # 2 MiB
MAX_IMPORT_GRAPH_NODES = 250
MAX_IMPORT_GRAPH_EDGES = 500
MAX_IMPORT_NOTES = 50
MAX_IMPORT_FINDINGS = 50
MAX_IMPORT_FLAGS = 50
MAX_IMPORT_TECHNIQUES = 25

_ALLOWED_FINDING_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_ALLOWED_FINDING_CATEGORIES = frozenset(
    {"crypto", "forensics", "web", "pwn", "reversing", "misc", "osint", "stego", "network", "other"}
)


class InvestigationImportError(ValueError):
    """Fixed, non-disclosing public error for investigation bundle parsers."""


def _validate_dag(graph: Any) -> tuple[int, int]:
    """Validate bounded graph size and verify acyclicity via iterative 3-color DFS."""
    if graph is None:
        return 0, 0
    if not isinstance(graph, dict):
        raise InvestigationImportError("Investigation 'graph' must be a JSON object")

    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise InvestigationImportError("Investigation graph 'nodes' and 'edges' must be lists")
    if len(nodes) > MAX_IMPORT_GRAPH_NODES:
        raise InvestigationImportError(f"Investigation graph exceeds {MAX_IMPORT_GRAPH_NODES}-node limit")
    if len(edges) > MAX_IMPORT_GRAPH_EDGES:
        raise InvestigationImportError(f"Investigation graph exceeds {MAX_IMPORT_GRAPH_EDGES}-edge limit")

    node_ids: set[str] = set()
    adj: dict[str, list[str]] = {}
    for idx, node in enumerate(nodes, start=1):
        if not isinstance(node, dict):
            raise InvestigationImportError(f"Graph node #{idx} must be an object")
        raw_id = str(node.get("id") or "").strip()
        if not raw_id or len(raw_id) > 80:
            raise InvestigationImportError(f"Graph node #{idx} requires a non-empty id <= 80 chars")
        if raw_id in node_ids:
            raise InvestigationImportError("Duplicate graph node id rejected")
        node_ids.add(raw_id)
        adj[raw_id] = []

    for idx, edge in enumerate(edges, start=1):
        if not isinstance(edge, dict):
            raise InvestigationImportError(f"Graph edge #{idx} must be an object")
        src = str(edge.get("source") or "").strip()
        dst = str(edge.get("target") or "").strip()
        if src not in node_ids or dst not in node_ids:
            raise InvestigationImportError(f"Graph edge #{idx} references unknown node id")
        if src == dst:
            raise InvestigationImportError("Investigation graph contains a self-loop cycle")
        adj[src].append(dst)

    # Iterative 3-color DFS: 0=unvisited, 1=visiting, 2=visited
    state: dict[str, int] = {}
    for start in node_ids:
        if state.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            cur, edge_idx = stack[-1]
            neighbors = adj[cur]
            if edge_idx >= len(neighbors):
                state[cur] = 2
                stack.pop()
                continue
            stack[-1] = (cur, edge_idx + 1)
            nxt = neighbors[edge_idx]
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                raise InvestigationImportError("Investigation graph contains a cycle")
            if nxt_state == 0:
                state[nxt] = 1
                stack.append((nxt, 0))

    return len(nodes), len(edges)


def parse_investigation_bundle_json(bundle_json: str) -> dict[str, Any]:
    """Parse and validate a <= 2 MiB Cyber-Workbench investigation bundle with duplicate-key & DAG cycle checks."""
    try:
        data = load_json_unique(bundle_json, max_bytes=MAX_INVESTIGATION_BUNDLE_BYTES)
    except RecipeImportError as exc:
        raise InvestigationImportError(str(exc)) from None
    except ValueError:
        raise InvestigationImportError("Invalid investigation bundle") from None
    if not isinstance(data, dict):
        raise InvestigationImportError("Investigation bundle must be a JSON object")

    nodes_count, edges_count = _validate_dag(data.get("graph"))

    notes = data.get("notes") or []
    findings = data.get("findings") or []
    flags = data.get("flags") or []
    techniques = data.get("techniques") or []

    if not all(isinstance(x, list) for x in (notes, findings, flags, techniques)):
        raise InvestigationImportError("'notes', 'findings', 'flags', and 'techniques' must be lists")
    if len(notes) > MAX_IMPORT_NOTES:
        raise InvestigationImportError(f"Investigation bundle exceeds {MAX_IMPORT_NOTES}-note limit")
    if len(findings) > MAX_IMPORT_FINDINGS:
        raise InvestigationImportError(f"Investigation bundle exceeds {MAX_IMPORT_FINDINGS}-finding limit")
    if len(flags) > MAX_IMPORT_FLAGS:
        raise InvestigationImportError(f"Investigation bundle exceeds {MAX_IMPORT_FLAGS}-flag limit")
    if len(techniques) > MAX_IMPORT_TECHNIQUES:
        raise InvestigationImportError(f"Investigation bundle exceeds {MAX_IMPORT_TECHNIQUES}-technique limit")

    return {
        "nodes_validated": nodes_count,
        "edges_validated": edges_count,
        "notes": notes,
        "findings": findings,
        "flags": flags,
        "techniques": techniques,
    }


def apply_investigation_import(
    db: Session,
    *,
    challenge: Challenge,
    actor_id: uuid.UUID,
    parsed: dict[str, Any],
    cipher: VaultCipher,
    dry_run: bool,
) -> dict[str, Any]:
    """Preview or atomically persist redacted notes/findings, vaulted flags, and techniques."""
    redactor = ReportRedactor(db, challenge, cipher)
    raw_rx = challenge.flag_format_regex.strip() if challenge.flag_format_regex else None
    comp_rx: re.Pattern[str] | None = None
    if raw_rx:
        try:
            comp_rx = compile_safe_flag_regex(raw_rx)
        except (ValueError, re.error):
            raw_rx = None
    allowed_prefixes = extract_custom_literal_prefixes(raw_rx)

    def _clean(text: str, *, fallback: str, max_len: int) -> str:
        if not text or not text.strip():
            return fallback
        protected = redactor.redact(text.strip())
        scrubbed = redact_forensics_text(protected, custom_regex=raw_rx, compiled_custom=comp_rx)
        return scrubbed[:max_len] if scrubbed.strip() else fallback

    warnings: list[str] = []
    notes_in: list[Any] = parsed["notes"]
    findings_in: list[Any] = parsed["findings"]
    flags_in: list[Any] = parsed["flags"]
    techniques_in: list[Any] = parsed["techniques"]

    existing_hmacs = set(
        db.scalars(select(Flag.value_hmac).where(Flag.challenge_id == challenge.id)).all()
    )

    def _normalize_flag(item: Any) -> str | None:
        if isinstance(item, dict):
            raw_val = str(item.get("value") or "").strip()
        elif isinstance(item, str):
            raw_val = item.strip()
        else:
            return None
        if not raw_val or len(raw_val) > 512:
            return None
        return raw_val

    def _normalize_technique(item: Any) -> tuple[str, str, str] | None:
        if isinstance(item, dict):
            raw_name = str(item.get("name") or "")
            raw_cat = str(item.get("category") or challenge.category or "misc").strip().lower()
            raw_desc = str(item.get("description") or "")
        elif isinstance(item, str):
            raw_name = item
            raw_cat = challenge.category or "misc"
            raw_desc = ""
        else:
            return None
        clean_name = _clean(raw_name, fallback="", max_len=120)
        if len(clean_name) < 2:
            return None
        cat = raw_cat if raw_cat in _ALLOWED_FINDING_CATEGORIES else "misc"
        return clean_name, cat, _clean(raw_desc, fallback="", max_len=2000)

    if dry_run:
        new_flags = 0
        dedup_flags = 0
        seen_batch: set[str] = set()
        for entry in flags_in:
            val = _normalize_flag(entry)
            if val is None:
                continue
            digest = cipher.compute_hmac(val)
            if digest in existing_hmacs or digest in seen_batch:
                dedup_flags += 1
            else:
                seen_batch.add(digest)
                new_flags += 1

        existing_linked = set(
            db.scalars(
                select(Technique.name)
                .join(ChallengeTechnique, ChallengeTechnique.technique_id == Technique.id)
                .where(ChallengeTechnique.challenge_id == challenge.id)
            ).all()
        )
        seen_techs: set[str] = set()
        preview_techs = 0
        for item in techniques_in:
            norm_tech = _normalize_technique(item)
            if norm_tech is None:
                continue
            t_name = norm_tech[0]
            if t_name not in existing_linked and t_name not in seen_techs:
                seen_techs.add(t_name)
                preview_techs += 1

        return {
            "dry_run": True,
            "nodes_validated": parsed["nodes_validated"],
            "edges_validated": parsed["edges_validated"],
            "notes_imported": sum(1 for n in notes_in if isinstance(n, (dict, str))),
            "findings_imported": sum(1 for f in findings_in if isinstance(f, (dict, str))),
            "flags_vaulted": new_flags,
            "flags_deduplicated": dedup_flags,
            "techniques_linked": preview_techs,
            "warnings": warnings,
        }

    notes_imported = 0
    for item in notes_in:
        if isinstance(item, str):
            raw_title = "Imported Note"
            raw_body = item
            pinned = False
        elif isinstance(item, dict):
            raw_title = str(item.get("title") or "Imported Note")
            raw_body = str(item.get("content_markdown") or item.get("content") or "")
            pinned = bool(item.get("pinned", False))
        else:
            warnings.append("Skipped malformed note entry.")
            continue
        title = _clean(raw_title, fallback="Imported Note", max_len=200)
        body = _clean(raw_body, fallback="", max_len=32_000)
        db.add(
            Note(
                challenge_id=challenge.id,
                created_by=actor_id,
                title=title,
                content_markdown=body,
                pinned=pinned,
            )
        )
        notes_imported += 1

    findings_imported = 0
    for item in findings_in:
        if isinstance(item, str):
            raw_title = "Imported Finding"
            raw_content = item
            category = challenge.category or "other"
            severity = "medium"
            evidence = None
        elif isinstance(item, dict):
            raw_title = str(item.get("title") or "Imported Finding")
            raw_content = str(item.get("content") or item.get("summary") or "")
            raw_cat = str(item.get("category") or challenge.category or "other").strip().lower()
            category = raw_cat if raw_cat in _ALLOWED_FINDING_CATEGORIES else "other"
            raw_sev = str(item.get("severity") or "medium").strip().lower()
            severity = raw_sev if raw_sev in _ALLOWED_FINDING_SEVERITIES else "medium"
            raw_ev = item.get("evidence")
            if isinstance(raw_ev, (dict, list)):
                redacted_ev = redactor.redact_structure(raw_ev)
                evidence = redact_flags_in_structure(redacted_ev, compiled_custom=comp_rx)
            else:
                evidence = None
        else:
            warnings.append("Skipped malformed finding entry.")
            continue
        db.add(
            Finding(
                challenge_id=challenge.id,
                created_by=actor_id,
                title=_clean(raw_title, fallback="Imported Finding", max_len=200),
                category=category,
                severity=severity,
                confidence="unverified",
                content=_clean(raw_content, fallback="", max_len=32_000),
                evidence_json=evidence,
            )
        )
        findings_imported += 1

    flags_vaulted = 0
    flags_deduplicated = 0
    for item in flags_in:
        raw_val = _normalize_flag(item)
        if raw_val is None:
            warnings.append("Skipped empty, malformed, or oversized flag entry.")
            continue
        digest = cipher.compute_hmac(raw_val)
        if digest in existing_hmacs:
            flags_deduplicated += 1
            continue
        existing_hmacs.add(digest)
        db.add(
            Flag(
                challenge_id=challenge.id,
                value_encrypted=cipher.encrypt(raw_val),
                value_hmac=digest,
                value_masked=mask_flag(raw_val, allowed_prefixes=allowed_prefixes),
                status="candidate",
                source_type="import",
            )
        )
        flags_vaulted += 1

    techniques_linked = 0
    existing_linked_ids = set(
        db.scalars(
            select(ChallengeTechnique.technique_id).where(
                ChallengeTechnique.challenge_id == challenge.id
            )
        ).all()
    )
    seen_tech_names: set[str] = set()
    for item in techniques_in:
        norm_tech = _normalize_technique(item)
        if norm_tech is None:
            continue
        clean_name, cat, clean_desc = norm_tech
        if clean_name in seen_tech_names:
            continue
        seen_tech_names.add(clean_name)
        tech = db.scalar(
            select(Technique).where(Technique.created_by == actor_id, Technique.name == clean_name)
        )
        if tech is None:
            tech = Technique(
                name=clean_name,
                category=cat,
                description=clean_desc,
                indicators_json=[],
                references_json=[],
                created_by=actor_id,
            )
            db.add(tech)
            db.flush()
        if tech.id not in existing_linked_ids:
            existing_linked_ids.add(tech.id)
            db.add(ChallengeTechnique(challenge_id=challenge.id, technique_id=tech.id))
            techniques_linked += 1

    db.flush()
    return {
        "dry_run": False,
        "nodes_validated": parsed["nodes_validated"],
        "edges_validated": parsed["edges_validated"],
        "notes_imported": notes_imported,
        "findings_imported": findings_imported,
        "flags_vaulted": flags_vaulted,
        "flags_deduplicated": flags_deduplicated,
        "techniques_linked": techniques_linked,
        "warnings": warnings,
    }
