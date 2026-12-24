"""Clean-room recipe bundle and CyberChef URL/JSON importer & exporter."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Literal

from engines.crypto.encodings import _MAX_RECIPE_STEPS, normalize_step

MAX_RECIPE_BUNDLE_BYTES = 524_288  # 512 KiB
MAX_IMPORTED_RECIPES = 25

_WORKBENCH_OP_ALIASES: dict[str, str] = {
    "reverse": "reverse_text",
    "xor": "xor_key",
    "base85_decode": "base85_decode",
    "a85_decode": "ascii85_decode",
    "url_decode": "url_decode",
    "url_encode": "url_encode",
    "html_decode": "html_decode",
    "html_encode": "html_encode",
}

_CYBERCHEF_NAME_MAP: dict[str, str] = {
    "from base64": "base64_decode",
    "to base64": "base64_encode",
    "from base32": "base32_decode",
    "to base32": "base32_encode",
    "from base58": "base58_decode",
    "to base58": "base58_encode",
    "from base85": "base85_decode",
    "to base85": "base85_encode",
    "from hex": "hex_decode",
    "to hex": "hex_encode",
    "url decode": "url_decode",
    "url encode": "url_encode",
    "from html entity": "html_decode",
    "to html entity": "html_encode",
    "rot13": "rot13",
    "rot47": "rot47",
    "from binary": "binary_decode",
    "to binary": "binary_encode",
    "from octal": "octal_decode",
    "to octal": "octal_encode",
    "from decimal": "decimal_decode",
    "to decimal": "decimal_encode",
    "reverse": "reverse_text",
    "xor": "xor_key",
    "vigenere decode": "vigenere_decrypt",
    "vigenère decode": "vigenere_decrypt",
    "vigenere encode": "vigenere_encrypt",
    "vigenère encode": "vigenere_encrypt",
    "rail fence cipher decode": "rail_fence_decrypt",
    "from morse code": "morse_decode",
    "to morse code": "morse_encode",
    "a1z26 cipher decode": "a1z26_decode",
    "remove whitespace": "strip_whitespace",
    "regular expression": "regex_extract",
}


class RecipeImportError(ValueError):
    """Fixed, non-disclosing public error for recipe import parsers."""


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """object_pairs_hook that fails closed on duplicate JSON keys without echoing raw keys."""
    seen: dict[str, Any] = {}
    for key, val in pairs:
        if key in seen:
            raise RecipeImportError("Duplicate JSON key rejected")
        seen[key] = val
    return seen


def load_json_unique(raw_text: str, *, max_bytes: int = MAX_RECIPE_BUNDLE_BYTES) -> Any:
    """Parse bounded UTF-8 JSON while rejecting duplicate keys and hiding raw parser fragments."""
    try:
        raw_bytes = raw_text.encode("utf-8")
    except UnicodeEncodeError:
        raise RecipeImportError("Invalid UTF-8 recipe payload") from None
    if len(raw_bytes) > max_bytes:
        raise RecipeImportError(f"JSON payload exceeds {max_bytes}-byte limit")
    try:
        return json.loads(raw_text, object_pairs_hook=reject_duplicate_keys)
    except json.JSONDecodeError:
        raise RecipeImportError("Invalid JSON payload") from None


def _extract_cyberchef_recipe_expr(raw_payload: str) -> str:
    text = raw_payload.strip()
    if "recipe=" in text:
        try:
            parsed = urllib.parse.urlparse(text)
            _ = parsed.port
        except ValueError:
            raise RecipeImportError("Invalid CyberChef recipe URL") from None
        candidates = []
        if parsed.fragment:
            candidates.append(parsed.fragment)
        if parsed.query:
            candidates.append(parsed.query)
        if not candidates:
            candidates.append(text.lstrip("#?"))
        for part in candidates:
            try:
                qs = urllib.parse.parse_qs(part, keep_blank_values=True)
            except ValueError:
                raise RecipeImportError("Invalid CyberChef recipe URL") from None
            if "recipe" in qs and qs["recipe"]:
                return qs["recipe"][0].strip()
    if text.startswith("recipe="):
        return urllib.parse.unquote(text[len("recipe=") :]).strip()
    raise RecipeImportError("Missing CyberChef 'recipe=' parameter")


_MAX_ARG_NESTING_DEPTH = 16
_MAX_CALL_ARGS_LEN = 32_768
_JS_ESCAPE_RE = re.compile(r"""\\([\\'"nt])""")
_JS_ESCAPE_MAP = {"\\": "\\", "'": "'", '"': '"', "n": "\n", "t": "\t"}


def _unescape_js_literal(inner: str) -> str:
    return _JS_ESCAPE_RE.sub(lambda m: _JS_ESCAPE_MAP[m.group(1)], inner)


def _find_top_level_colon(pair: str) -> int:
    quote: str | None = None
    escape = False
    depth = 0
    for idx, ch in enumerate(pair):
        if escape:
            escape = False
            continue
        if ch == "\\" and quote is not None:
            escape = True
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in ("{", "["):
            depth += 1
        elif ch in ("}", "]"):
            depth -= 1
        elif ch == ":" and depth == 0:
            return idx
    return -1


def _parse_arg_literal(token: str, *, _depth: int = 0) -> Any:
    if _depth > _MAX_ARG_NESTING_DEPTH:
        raise RecipeImportError("CyberChef argument nesting exceeds maximum depth")
    s = token.strip()
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if len(s) >= 2 and s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for pair in _split_top_level_tokens(inner):
            colon_idx = _find_top_level_colon(pair)
            if colon_idx == -1:
                raise RecipeImportError("Malformed CyberChef object literal argument")
            raw_k = _parse_arg_literal(pair[:colon_idx], _depth=_depth + 1)
            raw_v = _parse_arg_literal(pair[colon_idx + 1 :], _depth=_depth + 1)
            key_str = str(raw_k)
            if key_str in out:
                raise RecipeImportError("Duplicate key in CyberChef object literal")
            out[key_str] = raw_v
        return out
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return _unescape_js_literal(s[1:-1])
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s, 10)
        except ValueError:
            raise RecipeImportError("Invalid numeric argument in CyberChef recipe") from None
    if re.fullmatch(r"-?\d+\.\d+", s):
        try:
            return float(s)
        except ValueError:
            raise RecipeImportError("Invalid numeric argument in CyberChef recipe") from None
    return s


def _split_top_level_tokens(arg_str: str) -> list[str]:
    if len(arg_str) > _MAX_CALL_ARGS_LEN:
        raise RecipeImportError("CyberChef argument expression exceeds safety length limit")
    if not arg_str.strip():
        return []
    tokens: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    escape = False
    brace_depth = 0
    bracket_depth = 0
    for ch in arg_str:
        if escape:
            cur.append(ch)
            escape = False
            continue
        if ch == "\\" and quote is not None:
            cur.append(ch)
            escape = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
            continue
        if ch == "{":
            brace_depth += 1
            if brace_depth + bracket_depth > _MAX_ARG_NESTING_DEPTH:
                raise ValueError("CyberChef argument nesting exceeds maximum depth")
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                raise ValueError("Unbalanced '}' in CyberChef recipe arguments")
        elif ch == "[":
            bracket_depth += 1
            if brace_depth + bracket_depth > _MAX_ARG_NESTING_DEPTH:
                raise ValueError("CyberChef argument nesting exceeds maximum depth")
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                raise ValueError("Unbalanced ']' in CyberChef recipe arguments")
        elif ch == "," and brace_depth == 0 and bracket_depth == 0:
            tokens.append("".join(cur))
            cur.clear()
            continue
        cur.append(ch)
    if quote is not None or brace_depth != 0 or bracket_depth != 0:
        raise ValueError("Unterminated literal or brace in CyberChef recipe arguments")
    tokens.append("".join(cur))
    return tokens


def _split_top_level_args(arg_str: str) -> list[Any]:
    return [_parse_arg_literal(tok, _depth=0) for tok in _split_top_level_tokens(arg_str)]


def _parse_cyberchef_baked_calls(expr: str) -> list[tuple[str, list[Any]]]:
    """Scan CyberChef baked URL syntax: Op_Name(arg1,arg2)Next_Op(...)."""
    idx = 0
    n = len(expr)
    calls: list[tuple[str, list[Any]]] = []
    while idx < n:
        while idx < n and expr[idx] in " \t\r\n;":
            idx += 1
        if idx >= n:
            break
        paren_open = expr.find("(", idx)
        if paren_open == -1:
            raise RecipeImportError(f"Malformed CyberChef recipe near position {idx}")
        raw_name = expr[idx:paren_open].strip().replace("_", " ")
        if not raw_name or len(raw_name) > 80:
            raise RecipeImportError("Invalid CyberChef operation name")

        # Find matching ')' respecting quoted strings
        pos = paren_open + 1
        quote: str | None = None
        escape = False
        depth = 1
        while pos < n and depth > 0:
            ch = expr[pos]
            if escape:
                escape = False
            elif ch == "\\" and quote is not None:
                escape = True
            elif quote is not None:
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            pos += 1
        if depth != 0:
            raise RecipeImportError("Unbalanced parentheses in CyberChef call")
        raw_args = expr[paren_open + 1 : pos - 1]
        calls.append((raw_name, _split_top_level_args(raw_args)))
        if len(calls) > 64:
            raise RecipeImportError("CyberChef recipe exceeds 64 operation entries")
        idx = pos
    if not calls:
        raise RecipeImportError("CyberChef recipe contains no operations")
    return calls


def _map_cyberchef_op(
    raw_name: str,
    args: Any,
    warnings: list[str],
) -> dict[str, Any] | None:
    norm = re.sub(r"\s+", " ", raw_name.strip().lower())
    # CyberChef JSON sometimes uses {"option": ..., "string": ...} dicts inside args
    flat_args: list[Any] = args if isinstance(args, list) else []

    if norm == "rot13":
        amount = 13
        if len(flat_args) >= 4 and isinstance(flat_args[3], int) and not isinstance(flat_args[3], bool):
            amount = flat_args[3]
        elif flat_args and isinstance(flat_args[0], int) and not isinstance(flat_args[0], bool):
            amount = flat_args[0]
        if amount == 13:
            return {"op": "rot13", "params": {}}
        if -25 <= amount <= 25:
            return {"op": "caesar_shift", "params": {"shift": amount}}
        warnings.append("CyberChef ROT13 amount out of supported range (-25..25); skipped.")
        return None

    if norm == "xor":
        key_val = ""
        key_fmt = "hex"
        if flat_args:
            first = flat_args[0]
            if isinstance(first, dict):
                key_val = str(first.get("string") or "")
                opt = str(first.get("option") or "hex").lower()
                key_fmt = "utf8" if opt in ("utf8", "utf-8", "latin1") else "hex"
            else:
                key_val = str(first or "")
                if len(flat_args) >= 2 and isinstance(flat_args[1], str):
                    opt = flat_args[1].lower()
                    key_fmt = "utf8" if opt in ("utf8", "utf-8", "latin1") else "hex"
        if not key_val:
            warnings.append("CyberChef XOR op missing key parameter; skipped.")
            return None
        return {"op": "xor_key", "params": {"key": key_val, "key_format": key_fmt}}

    if norm in ("vigenere decode", "vigenère decode", "vigenere encode", "vigenère encode"):
        key_val = str(flat_args[0] if flat_args else "").strip()
        if not key_val:
            warnings.append("CyberChef Vigenere op missing key; skipped.")
            return None
        target = "vigenere_decrypt" if "decode" in norm else "vigenere_encrypt"
        return {"op": target, "params": {"key": key_val}}

    if norm == "rail fence cipher decode":
        rails = 3
        if flat_args and isinstance(flat_args[0], int) and not isinstance(flat_args[0], bool):
            rails = flat_args[0]
        return {"op": "rail_fence_decrypt", "params": {"rails": max(2, min(12, rails))}}

    if norm == "regular expression":
        pat = str(flat_args[1] if len(flat_args) >= 2 else (flat_args[0] if flat_args else "")).strip()
        if not pat:
            warnings.append("CyberChef Regular expression missing pattern; skipped.")
            return None
        return {"op": "regex_extract", "params": {"pattern": pat}}

    mapped = _CYBERCHEF_NAME_MAP.get(norm)
    if mapped is None:
        warnings.append("Unsupported CyberChef operation was skipped.")
        return None
    return {"op": mapped, "params": {}}


def _normalize_workbench_steps(
    raw_steps: Any,
    warnings: list[str],
) -> list[dict[str, Any]]:
    if not isinstance(raw_steps, list) or not raw_steps:
        raise RecipeImportError("Recipe 'steps' must be a non-empty list")
    if len(raw_steps) > _MAX_RECIPE_STEPS:
        raise RecipeImportError(f"Recipe exceeds {_MAX_RECIPE_STEPS}-step safety cap")
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_steps, start=1):
        if isinstance(entry, str):
            mapped_op = _WORKBENCH_OP_ALIASES.get(entry.strip(), entry.strip())
            try:
                op_id, params = normalize_step({"op": mapped_op, "params": {}})
            except ValueError as exc:
                raise RecipeImportError(f"Step {idx}: {exc}") from None
            out.append({"op": op_id, "params": params})
            continue
        if isinstance(entry, dict):
            raw_op = str(entry.get("op") or entry.get("operation") or "").strip()
            mapped_op = _WORKBENCH_OP_ALIASES.get(raw_op, raw_op)
            if mapped_op == "regex_extract" and isinstance(entry.get("params"), dict) and "pattern" in entry["params"]:
                params = {"pattern": str(entry["params"]["pattern"])}
                try:
                    op_id, norm_p = normalize_step({"op": mapped_op, "params": params})
                except ValueError as exc:
                    raise RecipeImportError(f"Step {idx}: {exc}") from None
                out.append({"op": op_id, "params": norm_p})
            else:
                try:
                    op_id, norm_p = normalize_step({"op": mapped_op, "params": entry.get("params") or {}})
                except ValueError as exc:
                    raise RecipeImportError(f"Step {idx}: {exc}") from None
                out.append({"op": op_id, "params": norm_p})
            continue
        raise RecipeImportError(f"Step {idx} must be an object or string")
    return out


def import_recipes_payload(
    raw_payload: str,
    *,
    fmt: Literal["auto", "cyberchef_url", "cyberchef_json", "workbench_json"] = "auto",
) -> dict[str, Any]:
    """Parse a CyberChef URL, CyberChef JSON array, or Cyber-Workbench JSON recipe bundle."""
    try:
        raw_bytes = raw_payload.encode("utf-8")
    except UnicodeEncodeError:
        raise RecipeImportError("Invalid UTF-8 recipe payload") from None
    if len(raw_bytes) > MAX_RECIPE_BUNDLE_BYTES:
        raise RecipeImportError(f"Recipe import payload exceeds {MAX_RECIPE_BUNDLE_BYTES}-byte limit")
    trimmed = raw_payload.strip()
    if not trimmed:
        raise RecipeImportError("Recipe import payload cannot be empty")

    detected = fmt
    if fmt == "auto":
        if "recipe=" in trimmed:
            detected = "cyberchef_url"
        elif trimmed.startswith("["):
            detected = "cyberchef_json"
        else:
            detected = "workbench_json"

    warnings: list[str] = []
    recipes_out: list[dict[str, Any]] = []

    if detected == "cyberchef_url":
        expr = _extract_cyberchef_recipe_expr(trimmed)
        if expr.startswith("["):
            parsed = load_json_unique(expr)
            if not isinstance(parsed, list):
                raise RecipeImportError("CyberChef JSON recipe must be an array")
            calls = [(str(item.get("op") or ""), item.get("args") or []) for item in parsed if isinstance(item, dict)]
        else:
            calls = _parse_cyberchef_baked_calls(expr)
        steps: list[dict[str, Any]] = []
        for raw_op, raw_args in calls:
            step = _map_cyberchef_op(raw_op, raw_args, warnings)
            if step is not None:
                steps.append(step)
        if len(steps) > _MAX_RECIPE_STEPS:
            warnings.append(f"CyberChef recipe truncated from {len(steps)} to {_MAX_RECIPE_STEPS} steps.")
            steps = steps[:_MAX_RECIPE_STEPS]
        if not steps:
            raise RecipeImportError("No supported CyberChef operations could be mapped from URL")
        recipes_out.append(
            {
                "name": "Imported CyberChef Recipe",
                "description": "Imported cleanly from CyberChef URL.",
                "steps": steps,
                "tags": ["cyberchef", "imported"],
                "warnings": list(warnings),
            }
        )
        return {"detected_format": detected, "recipes": recipes_out, "warnings": warnings}

    data = load_json_unique(trimmed)
    if detected == "cyberchef_json":
        if not isinstance(data, list) or not data:
            raise RecipeImportError("CyberChef JSON recipe must be a non-empty array of operations")
        steps = []
        for item in data:
            if not isinstance(item, dict) or "op" not in item:
                raise RecipeImportError("Each CyberChef JSON item must be an object with 'op'")
            step = _map_cyberchef_op(str(item["op"]), item.get("args") or [], warnings)
            if step is not None:
                steps.append(step)
        if len(steps) > _MAX_RECIPE_STEPS:
            warnings.append(f"CyberChef recipe truncated from {len(steps)} to {_MAX_RECIPE_STEPS} steps.")
            steps = steps[:_MAX_RECIPE_STEPS]
        if not steps:
            raise RecipeImportError("No supported CyberChef operations could be mapped")
        recipes_out.append(
            {
                "name": "Imported CyberChef JSON Recipe",
                "description": "Imported cleanly from CyberChef JSON array.",
                "steps": steps,
                "tags": ["cyberchef", "imported"],
                "warnings": list(warnings),
            }
        )
        return {"detected_format": detected, "recipes": recipes_out, "warnings": warnings}

    # workbench_json
    if not isinstance(data, dict):
        raise RecipeImportError("Recipe bundle must be a JSON object")
    raw_list = data.get("recipes") if "recipes" in data else [data]
    if not isinstance(raw_list, list) or not raw_list:
        raise RecipeImportError("Recipe bundle must contain at least one recipe")
    if len(raw_list) > MAX_IMPORTED_RECIPES:
        raise RecipeImportError(f"Recipe bundle exceeds maximum of {MAX_IMPORTED_RECIPES} recipes")

    for idx, entry in enumerate(raw_list, start=1):
        if not isinstance(entry, dict):
            raise RecipeImportError(f"Recipe #{idx} must be a JSON object")
        name = str(entry.get("name") or f"Imported Recipe {idx}").strip()[:120]
        if len(name) < 2:
            name = f"Imported Recipe {idx}"
        desc = str(entry.get("description") or "").strip()[:2000]
        raw_tags = entry.get("tags") if isinstance(entry.get("tags"), list) else []
        tags = [str(t).strip()[:32] for t in raw_tags if str(t).strip()][:10]
        steps = _normalize_workbench_steps(entry.get("steps"), warnings)
        recipes_out.append(
            {
                "name": name,
                "description": desc,
                "steps": steps,
                "tags": tags,
                "warnings": [],
            }
        )
    return {"detected_format": detected, "recipes": recipes_out, "warnings": warnings}


def export_workbench_recipe_bundle(recipes: list[dict[str, Any]]) -> dict[str, Any]:
    """Serialize owner-scoped recipes into a clean portable CTFForge bundle."""
    return {
        "schema": "ctfforge.recipes.v1",
        "recipes": [
            {
                "name": str(r.get("name") or "Recipe"),
                "description": str(r.get("description") or ""),
                "steps": list(r.get("steps") or []),
                "tags": list(r.get("tags") or []),
            }
            for r in recipes[:MAX_IMPORTED_RECIPES]
        ],
    }
