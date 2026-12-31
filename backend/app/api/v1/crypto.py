"""Phase 6a Crypto Lab REST API endpoints."""

from __future__ import annotations

import base64
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.api.v1.write_access import audited_file_read, get_write_context, get_write_user
from app.db.base import utc_now
from app.db.models import ChallengeFile, Setting, User
from app.deps import (
    get_app_settings,
    get_auth_context,
    get_client_ip,
    get_current_user,
    get_db,
)
from app.schemas.crypto import (
    CryptoAutoSolveRequest,
    CryptoClassicalRequest,
    CryptoFrequencyRequest,
    CryptoHashRequest,
    CryptoPaddingOracleRequest,
    CryptoRecipeRequest,
    CryptoRecipeStep,
    CryptoRsaRequest,
    CryptoSymmetricRequest,
    CryptoXorRequest,
    RecipeImportRequest,
    SavedRecipeCreateRequest,
    SavedRecipeResponse,
)
from app.services.audit import log_audit
from app.services.challenges import get_challenge_or_404
from app.services.timeline import record_timeline
from app.uploads.storage import redact_artifact_filename, resolve_blob_path
from engines.crypto import (
    DES_OBSOLETE_WARNING,
    SUPPORTED_OPERATIONS,
    analyze_frequency,
    analyze_hash_and_digests,
    export_workbench_recipe_bundle,
    import_recipes_payload,
    run_autosolve,
    run_classical_cipher,
    run_recipe,
    run_rsa_toolkit,
    run_symmetric_cipher,
    run_xor_analysis,
    simulate_cbc_padding_oracle,
)
from engines.crypto.encodings import normalize_step
from engines.crypto.recipes_io import RecipeImportError
from engines.flags import compile_safe_flag_regex, extract_flag_candidates
from engines.forensics.redaction import redact_forensics_text

router = APIRouter(prefix="/crypto", tags=["crypto"])

_MAX_ARTIFACT_LOAD_BYTES = 32_768
_MAX_SAVED_RECIPES_PER_USER = 100
_RECIPE_SETTING_PREFIX = "crypto_recipe:"


def _handle_crypto_error(exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=str(exc),
    )


def _resolve_auth_and_flag_regex(request: Request, challenge_id: uuid.UUID | None) -> str | None:
    """Resolve auth & optional challenge flag regex inside a short-lived DB session."""
    with request.app.state.session_factory() as db:
        ctx = get_auth_context(request, db, request.app.state.settings)
        if challenge_id is not None:
            ch = get_challenge_or_404(db, challenge_id, ctx.user)
            return ch.flag_format_regex
    return None


@router.get("/catalog")
def get_crypto_catalog(
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return Crypto Lab module metadata, supported operations, and technical limitations."""
    _ = user
    return {
        "modules": [
            {
                "id": "autosolve",
                "title": "AutoSolve & Triage",
                "description": "Bounded multi-layer beam search over encodings, classical ciphers, and single-byte XOR.",
                "limitations": "Capped at 8,192 chars, 24 expanded / 96 visited states, and 2.0s cooperative budget; never claims verified recovery unless a decoded state matches a valid flag pattern.",
            },
            {
                "id": "recipe",
                "title": "Encoding & Transform Recipes",
                "description": "Chainable codecs (Base64/32/58/URL/Hex/Binary/Octal/Decimal/Ascii85/ROT/Zlib).",
                "limitations": "Bounded at 12 steps and 256 KB zlib decompression.",
            },
            {
                "id": "classical",
                "title": "Classical Ciphers & Frequency",
                "description": "Caesar, Atbash, Affine, Vigenère key recovery, Rail Fence, Substitution, Morse, Baconian, and IoC/chi-squared statistics.",
                "limitations": "Brute-force and statistical break modes are capped at 16,384 chars (1,024-char scoring prefix); very short ciphertexts (<20 letters) may not rank accurately.",
            },
            {
                "id": "xor",
                "title": "XOR Workbench",
                "description": "Single-byte brute-force, repeating-key Hamming breaker, and interactive crib dragging.",
                "limitations": "Repeating-key break and crib-drag are capped at 8,192 decoded bytes (crib <= 256 bytes); assumes ASCII/English scoring unless inspected manually in hex.",
            },
            {
                "id": "symmetric",
                "title": "Symmetric Ciphers & ECB Detector",
                "description": "AES (ECB/CBC/CTR/GCM), ChaCha20, ECB block-repetition analysis, and legacy DES.",
                "limitations": DES_OBSOLETE_WARNING,
            },
            {
                "id": "rsa",
                "title": "RSA Attack Toolkit",
                "description": "Textbook RSA decrypt plus Small-e root, Fermat, Trial Division/Pollard rho, Wiener, Common Modulus, and Håstad CRT Broadcast.",
                "limitations": "Bounded iteration budgets apply to classical/CTF factorization attacks.",
            },
            {
                "id": "padding_oracle",
                "title": "CBC Padding Oracle Simulator",
                "description": "Controlled offline AES-CBC PKCS#7 byte-by-byte intermediate state recovery simulator.",
                "limitations": "Local educational simulator only (<= 8 blocks); never targets remote hosts.",
            },
            {
                "id": "hash",
                "title": "Hash ID & Digests",
                "description": "Hash format classification with ambiguity warnings and local digest calculation.",
                "limitations": "Format ID cannot disambiguate equal-length raw hex digests (e.g., MD5 vs NTLM) or crack hashes.",
            },
        ],
        "recipe_operations": list(SUPPORTED_OPERATIONS),
        "des_warning": DES_OBSOLETE_WARNING,
    }


@router.post("/recipe")
def execute_recipe(
    payload: CryptoRecipeRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    steps_raw: list[Any] = [
        step.model_dump() if isinstance(step, CryptoRecipeStep) else step
        for step in payload.steps
    ]
    try:
        result = run_recipe(payload.text, steps_raw)
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc
    result["matched_flags"] = (
        extract_flag_candidates(str(result.get("final_output") or ""), custom_regex=custom_rx)
        if result.get("success")
        else []
    )
    return result


def _parse_recipe_setting_key(key: str) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    parts = key.split(":")
    if len(parts) != 3 or parts[0] != "crypto_recipe":
        return None, None
    try:
        return uuid.UUID(parts[1]), uuid.UUID(parts[2])
    except ValueError:
        return None, None


def _serialize_saved_recipe(row: Setting) -> SavedRecipeResponse | None:
    owner_id, recipe_id = _parse_recipe_setting_key(row.key)
    if recipe_id is None or not isinstance(row.value_json, dict):
        return None
    data = row.value_json
    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list):
        return None
    steps: list[CryptoRecipeStep] = []
    for st in raw_steps:
        if isinstance(st, dict) and isinstance(st.get("op"), str):
            params = st.get("params") if isinstance(st.get("params"), dict) else {}
            steps.append(CryptoRecipeStep(op=st["op"], params=params))
    created_at_str = (
        str(data.get("created_at") or "")
        or (row.updated_at.isoformat() if hasattr(row.updated_at, "isoformat") else utc_now().isoformat())
    )
    return SavedRecipeResponse(
        id=recipe_id,
        name=str(data.get("name") or "Saved Recipe"),
        description=str(data.get("description") or ""),
        steps=steps,
        tags=[str(t) for t in (data.get("tags") or []) if str(t).strip()][:10],
        created_by=owner_id or row.updated_by,
        created_at=created_at_str,
    )


def _persist_saved_recipe(
    db: Session,
    *,
    actor: User,
    name: str,
    description: str,
    steps: list[CryptoRecipeStep],
    tags: list[str],
    ip_address: str | None,
) -> SavedRecipeResponse:
    norm_steps: list[dict[str, Any]] = []
    for st in steps:
        op_id, norm_p = normalize_step({"op": st.op, "params": dict(st.params)})
        norm_steps.append({"op": op_id, "params": norm_p})
    clean_name = redact_forensics_text(name.strip())[:120]
    if len(clean_name) < 2:
        raise HTTPException(status_code=400, detail="Recipe name must be at least 2 characters")
    clean_desc = redact_forensics_text(description.strip())[:2000]
    clean_tags: list[str] = []
    for tag in tags[:10]:
        t = redact_forensics_text(str(tag).strip())[:32]
        if t and t not in clean_tags:
            clean_tags.append(t)

    recipe_id = uuid.uuid4()
    created_at_iso = utc_now().isoformat()
    setting = Setting(
        key=f"{_RECIPE_SETTING_PREFIX}{actor.id}:{recipe_id}",
        value_json={
            "name": clean_name,
            "description": clean_desc,
            "steps": norm_steps,
            "tags": clean_tags,
            "created_at": created_at_iso,
        },
        is_secret=False,
        updated_by=actor.id,
    )
    db.add(setting)
    db.flush()
    log_audit(
        db,
        action="crypto.recipe.saved",
        actor_user_id=actor.id,
        target_type="saved_recipe",
        target_id=str(recipe_id),
        metadata={"step_count": len(norm_steps)},
        ip_address=ip_address,
    )
    serialized = _serialize_saved_recipe(setting)
    assert serialized is not None
    return serialized


@router.get("/recipes")
def list_saved_recipes(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """List owner-scoped parameterized encoding/cipher recipes."""
    prefix = _RECIPE_SETTING_PREFIX if user.role == "admin" else f"{_RECIPE_SETTING_PREFIX}{user.id}:"
    rows = db.scalars(
        select(Setting).where(Setting.key.startswith(prefix)).order_by(Setting.updated_at.desc()).limit(200)
    ).all()
    items = [item.model_dump() for row in rows if (item := _serialize_saved_recipe(row)) is not None]
    bundle = export_workbench_recipe_bundle(items)
    return {"items": items, "bundle": bundle}


@router.post("/recipes", response_model=SavedRecipeResponse, status_code=status.HTTP_201_CREATED)
def create_saved_recipe(
    payload: SavedRecipeCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> SavedRecipeResponse:
    """Persist an owner-scoped parameterized encoding/cipher recipe."""
    if user.role != "admin":
        prefix = f"{_RECIPE_SETTING_PREFIX}{user.id}:"
        count = int(db.scalar(select(func.count()).select_from(Setting).where(Setting.key.startswith(prefix))) or 0)
        if count >= _MAX_SAVED_RECIPES_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Saved recipe limit reached",
            )
    try:
        saved = _persist_saved_recipe(
            db,
            actor=user,
            name=payload.name,
            description=payload.description,
            steps=payload.steps,
            tags=payload.tags,
            ip_address=get_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    db.commit()
    return saved


@router.delete("/recipes/{recipe_id}")
def delete_saved_recipe(
    recipe_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    """Delete an owner-scoped saved recipe."""
    suffix = f":{recipe_id}"
    row = db.scalar(
        select(Setting).where(Setting.key.startswith(_RECIPE_SETTING_PREFIX), Setting.key.endswith(suffix))
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved recipe not found")
    owner_id, _ = _parse_recipe_setting_key(row.key)
    if user.role != "admin" and owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this recipe")
    db.delete(row)
    log_audit(
        db,
        action="crypto.recipe.deleted",
        actor_user_id=user.id,
        target_type="saved_recipe",
        target_id=str(recipe_id),
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


@router.post("/recipes/import")
def import_recipes(
    payload: RecipeImportRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Validate and optionally persist CyberChef URL/JSON or Cyber-Workbench recipe bundles."""
    try:
        parsed = import_recipes_payload(payload.raw_payload, fmt=payload.format)
    except RecipeImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid recipe import payload",
        ) from None

    saved_items: list[dict[str, Any]] = []
    if payload.save:
        if user.role != "admin":
            prefix = f"{_RECIPE_SETTING_PREFIX}{user.id}:"
            existing = int(
                db.scalar(select(func.count()).select_from(Setting).where(Setting.key.startswith(prefix))) or 0
            )
            if existing + len(parsed["recipes"]) > _MAX_SAVED_RECIPES_PER_USER:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Saved recipe limit exceeded for bundle import",
                )
        try:
            for item in parsed["recipes"]:
                step_models = [CryptoRecipeStep(op=s["op"], params=s.get("params") or {}) for s in item["steps"]]
                saved = _persist_saved_recipe(
                    db,
                    actor=user,
                    name=item["name"],
                    description=item.get("description") or "",
                    steps=step_models,
                    tags=item.get("tags") or [],
                    ip_address=get_client_ip(request),
                )
                saved_items.append(saved.model_dump())
        except RecipeImportError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from None
        except (ValidationError, ValueError):
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid recipe step parameters",
            ) from None
        log_audit(
            db,
            action="crypto.recipe.imported",
            actor_user_id=user.id,
            target_type="saved_recipe_bundle",
            target_id=parsed["detected_format"],
            metadata={"imported_count": len(saved_items), "warning_count": len(parsed["warnings"])},
            ip_address=get_client_ip(request),
        )
        db.commit()

    return {
        "detected_format": parsed["detected_format"],
        "recipes": parsed["recipes"],
        "warnings": parsed["warnings"],
        "saved": payload.save,
        "saved_items": saved_items,
    }


@router.post("/frequency")
def execute_frequency(
    payload: CryptoFrequencyRequest,
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    _ = user
    return analyze_frequency(payload.text)


@router.post("/classical")
def execute_classical(
    payload: CryptoClassicalRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    try:
        result = run_classical_cipher(payload.cipher, payload.mode, payload.text, payload.params)
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc
    result["matched_flags"] = extract_flag_candidates(
        str(result.get("output") or ""),
        custom_regex=custom_rx,
    )
    for cand in result.get("candidates", []):
        if isinstance(cand, dict):
            cand["matched_flags"] = extract_flag_candidates(
                str(cand.get("output") or ""),
                custom_regex=custom_rx,
            )
    return result


@router.post("/xor")
def execute_xor(
    payload: CryptoXorRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    try:
        return run_xor_analysis(
            payload.mode,
            payload.model_dump(exclude={"challenge_id"}),
            custom_flag_regex=custom_rx,
        )
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc


@router.post("/symmetric")
def execute_symmetric(
    payload: CryptoSymmetricRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    try:
        result = run_symmetric_cipher(**payload.model_dump(exclude={"challenge_id"}))
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc
    result["matched_flags"] = (
        extract_flag_candidates(str(result.get("output_utf8") or ""), custom_regex=custom_rx)
        if result.get("operation") == "decrypt"
        else []
    )
    return result


@router.post("/rsa")
def execute_rsa(
    payload: CryptoRsaRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    try:
        result = run_rsa_toolkit(payload.attack, payload.model_dump(exclude={"challenge_id"}))
    except (ValueError, ZeroDivisionError, OverflowError) as exc:
        raise _handle_crypto_error(exc) from exc
    result["matched_flags"] = extract_flag_candidates(
        str(result.get("m_utf8") or ""),
        custom_regex=custom_rx,
    )
    return result


@router.post("/padding-oracle")
def execute_padding_oracle(
    payload: CryptoPaddingOracleRequest,
    request: Request,
) -> dict[str, Any]:
    custom_rx = _resolve_auth_and_flag_regex(request, payload.challenge_id)
    try:
        result = simulate_cbc_padding_oracle(**payload.model_dump(exclude={"challenge_id"}))
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc
    result["matched_flags"] = extract_flag_candidates(
        str(result.get("recovered_plaintext_utf8") or ""),
        custom_regex=custom_rx,
    )
    return result


@router.post("/hash")
def execute_hash(
    payload: CryptoHashRequest,
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    _ = user
    try:
        return analyze_hash_and_digests(payload.text, mode=payload.mode)
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc


@router.post("/autosolve")
def execute_autosolve(
    payload: CryptoAutoSolveRequest,
    request: Request,
) -> dict[str, Any]:
    # Resolve auth & optional challenge metadata in a short-lived DB session so no connection is held during CPU search.
    ch_id: uuid.UUID | None = None
    custom_rx: str | None = None
    with request.app.state.session_factory() as db:
        ctx = get_auth_context(request, db, request.app.state.settings)
        actor_id = ctx.user.id
        if payload.challenge_id is not None:
            ch = get_challenge_or_404(db, payload.challenge_id, ctx.user)
            ch_id = ch.id
            custom_rx = ch.flag_format_regex

    try:
        result = run_autosolve(
            payload.text,
            custom_flag_regex=custom_rx,
            max_depth=payload.max_depth,
        )
    except ValueError as exc:
        raise _handle_crypto_error(exc) from exc

    if ch_id is not None:
        with request.app.state.session_factory() as db:
            actor = get_write_context(request, db).user
            fresh = get_challenge_or_404(db, ch_id, actor)
            if actor.id != actor_id or fresh.flag_format_regex != custom_rx:
                raise HTTPException(status_code=409, detail="Challenge context changed, retry analysis")
            record_timeline(
                db,
                challenge_id=ch_id,
                actor_user_id=actor_id,
                event_type="crypto.autosolve",
                summary=(
                    f"Crypto Lab AutoSolve explored {result['states_explored']} states "
                    f"(verified_recovery={result['verified_recovery']})"
                ),
                details={
                    "verified_recovery": result["verified_recovery"],
                    "candidate_count": len(result["candidates"]),
                },
            )
            log_audit(
                db,
                action="crypto.autosolve",
                actor_user_id=actor_id,
                target_type="challenge",
                target_id=str(ch_id),
                metadata={"verified_recovery": result["verified_recovery"]},
                ip_address=get_client_ip(request),
            )
            db.commit()

    return result


@router.get("/challenges/{challenge_id}/files/{file_id}/load")
def load_challenge_file_into_crypto_lab(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    """Safely load up to 32 KB of a challenge artifact into Crypto Lab formats."""
    response.headers["Cache-Control"] = "no-store"
    get_challenge_or_404(db, challenge_id, user)
    cf = db.scalar(
        select(ChallengeFile).where(
            ChallengeFile.id == file_id,
            ChallengeFile.challenge_id == challenge_id,
        )
    )
    if cf is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found",
            headers={"Cache-Control": "no-store"},
        )

    try:
        blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
        with blob_path.open("rb") as fh:
            raw = fh.read(_MAX_ARTIFACT_LOAD_BYTES)
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
            headers={"Cache-Control": "no-store"},
        ) from exc

    actor_id = user.id
    with audited_file_read(request, db, cf, actor_id) as (ch, current):
        cf_size = current.size_bytes
        safe_filename = redact_artifact_filename(
            current.original_filename, custom_regex=ch.flag_format_regex,
        )
        log_audit(
            db,
            action="crypto.file_loaded",
            actor_user_id=actor_id,
            target_type="challenge_file",
            target_id=str(file_id),
            metadata={
                "challenge_id": str(challenge_id),
                "filename": safe_filename,
                "sha256": current.sha256,
                "size_bytes": cf_size,
                "loaded_bytes": len(raw),
                "truncated": cf_size > len(raw),
            },
            ip_address=get_client_ip(request),
            compiled_custom=compile_safe_flag_regex(ch.flag_format_regex),
        )

    return {
        "file_id": str(file_id),
        "challenge_id": str(challenge_id),
        "filename": safe_filename,
        "size_bytes": cf_size,
        "loaded_bytes": len(raw),
        "truncated": cf_size > len(raw),
        "utf8_text": raw.decode("utf-8", errors="replace"),
        "hex_text": raw.hex(),
        "base64_text": base64.b64encode(raw).decode("ascii"),
    }
