"""Strict AST policy validation for hash-bound, AST-interpreted offline Python scripts."""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass

MAX_SCRIPT_BYTES = 16_384
MAX_AST_NODES = 1_500
MAX_AST_DEPTH = 14
MAX_SCRIPT_INPUT_BYTES = 1_048_576  # 1 MiB

ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "base64",
        "binascii",
        "codecs",
        "collections",
        "hmac",
        "html",
        "hashlib",
        "itertools",
        "json",
        "math",
        "re",
        "string",
        "struct",
        "urllib.parse",
        "zlib",
    }
)

ALLOWED_IMPORT_SYMBOLS: dict[str, frozenset[str]] = {
    "base64": frozenset(
        {
            "b64encode",
            "b64decode",
            "urlsafe_b64encode",
            "urlsafe_b64decode",
            "b32encode",
            "b32decode",
            "b16encode",
            "b16decode",
            "b85encode",
            "b85decode",
        }
    ),
    "binascii": frozenset({"hexlify", "unhexlify", "crc32"}),
    "codecs": frozenset({"encode", "decode"}),
    "collections": frozenset({"Counter"}),
    "hashlib": frozenset({"md5", "sha1", "sha256", "sha384", "sha512"}),
    "hmac": frozenset({"digest"}),
    "html": frozenset({"escape", "unescape"}),
    "itertools": frozenset({"islice", "cycle", "repeat", "product", "permutations", "combinations"}),
    "json": frozenset({"loads", "dumps"}),
    "math": frozenset({"gcd", "lcm", "isqrt", "floor", "ceil", "log", "log2", "sqrt", "comb", "perm"}),
    "re": frozenset({"findall", "search", "sub"}),
    "string": frozenset({"ascii_lowercase", "ascii_uppercase", "ascii_letters", "digits", "hexdigits", "printable"}),
    "struct": frozenset({"pack", "unpack", "calcsize"}),
    "urllib.parse": frozenset({"quote", "unquote", "quote_plus", "unquote_plus"}),
    "zlib": frozenset({"compress", "decompress"}),
}

FORBIDDEN_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "builtins",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "format",
        "format_map",
        "Formatter",
        "getattr",
        "globals",
        "help",
        "input",
        "locals",
        "memoryview",
        "object",
        "open",
        "quit",
        "setattr",
        "super",
        "sys",
        "type",
        "vars",
        "warnings",
    }
)

_FORBIDDEN_ATTR_PREFIXES = ("_", "gi_", "cr_", "ag_", "f_", "tb_", "func_", "im_", "co_")

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.Expr,
    ast.Assign,
    ast.AugAssign,
    ast.Return,
    ast.Pass,
    ast.Break,
    ast.Continue,
    ast.If,
    ast.For,
    ast.While,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Import,
    ast.ImportFrom,
    ast.alias,
    ast.Constant,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.Del,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.Call,
    ast.keyword,
    ast.Attribute,
    ast.Subscript,
    ast.Slice,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.Lambda,
    ast.Starred,
    # Operators
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.LShift,
    ast.RShift,
    ast.BitOr,
    ast.BitXor,
    ast.BitAnd,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.Invert,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
)


class ScriptPolicyError(ValueError):
    """Raised when a user script violates the offline AST sandbox policy."""


@dataclass(frozen=True)
class ScriptValidationResult:
    code_sha256: str
    imports_used: tuple[str, ...]
    ast_node_count: int


def compute_code_sha256(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _is_forbidden_name(name: str) -> bool:
    if name.startswith("_") or name.endswith("__"):
        return True
    if name in FORBIDDEN_IDENTIFIERS:
        return True
    return any(name.startswith(pref) for pref in _FORBIDDEN_ATTR_PREFIXES)


def _check_depth(node: ast.AST, depth: int = 0) -> None:
    if depth > MAX_AST_DEPTH:
        raise ScriptPolicyError(f"Script nesting depth exceeds limit ({MAX_AST_DEPTH})")
    for child in ast.iter_child_nodes(node):
        _check_depth(child, depth + 1)


def validate_safe_python_script(code: str) -> ScriptValidationResult:
    """Validate an offline Python analysis script against a strict AST allowlist."""
    if not isinstance(code, str):
        raise ScriptPolicyError("Script code must be a string")
    raw = code.encode("utf-8")
    if not raw.strip():
        raise ScriptPolicyError("Script code cannot be empty")
    if len(raw) > MAX_SCRIPT_BYTES:
        raise ScriptPolicyError(f"Script exceeds maximum size of {MAX_SCRIPT_BYTES} bytes")
    if "\x00" in code:
        raise ScriptPolicyError("Script cannot contain NUL bytes")

    try:
        tree = ast.parse(code, filename="safe_script.py", mode="exec")
    except SyntaxError as exc:
        raise ScriptPolicyError(f"Syntax error at line {exc.lineno}: {exc.msg}") from None
    except (RecursionError, MemoryError):
        raise ScriptPolicyError("Script parser complexity exceeds safety limit") from None

    _check_depth(tree)

    node_count = 0
    imports_used: set[str] = set()
    imported_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        node_count += 1
        if node_count > MAX_AST_NODES:
            raise ScriptPolicyError(f"Script AST exceeds maximum node limit ({MAX_AST_NODES})")

        if not isinstance(node, _ALLOWED_AST_NODES):
            raise ScriptPolicyError(f"Unsupported syntax construct: {type(node).__name__}")

        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    raise ScriptPolicyError(f"Forbidden import: '{alias.name}'")
                if alias.asname and _is_forbidden_name(alias.asname):
                    raise ScriptPolicyError(f"Forbidden import alias: '{alias.asname}'")
                imports_used.add(alias.name)
                bound_name = alias.asname or alias.name.split(".", 1)[0]
                imported_aliases[bound_name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                raise ScriptPolicyError("Relative imports are forbidden")
            if node.module not in ALLOWED_IMPORTS:
                raise ScriptPolicyError(f"Forbidden import from: '{node.module}'")
            allowed_syms = ALLOWED_IMPORT_SYMBOLS[node.module]
            for alias in node.names:
                if alias.name == "*":
                    raise ScriptPolicyError("Wildcard imports are forbidden")
                if alias.name not in allowed_syms:
                    raise ScriptPolicyError(f"Forbidden symbol '{alias.name}' from '{node.module}'")
                if alias.asname and _is_forbidden_name(alias.asname):
                    raise ScriptPolicyError(f"Forbidden import alias: '{alias.asname}'")
            imports_used.add(node.module)
        elif isinstance(node, ast.Attribute):
            if _is_forbidden_name(node.attr):
                raise ScriptPolicyError(f"Forbidden attribute access: '{node.attr}'")
            if isinstance(node.value, ast.Name) and node.value.id in imported_aliases:
                mod_name = imported_aliases[node.value.id]
                if "." not in mod_name and node.attr not in ALLOWED_IMPORT_SYMBOLS[mod_name]:
                    raise ScriptPolicyError(f"Forbidden module attribute '{mod_name}.{node.attr}'")
        elif isinstance(node, ast.Name):
            if _is_forbidden_name(node.id):
                raise ScriptPolicyError(f"Forbidden identifier: '{node.id}'")
        elif isinstance(node, ast.FunctionDef):
            if _is_forbidden_name(node.name):
                raise ScriptPolicyError(f"Forbidden function name: '{node.name}'")
            if node.decorator_list:
                raise ScriptPolicyError("Decorators are not permitted")
        elif isinstance(node, ast.arg):
            if _is_forbidden_name(node.arg):
                raise ScriptPolicyError(f"Forbidden parameter name: '{node.arg}'")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and _is_forbidden_name(node.func.id):
                raise ScriptPolicyError(f"Forbidden call: '{node.func.id}'")

    return ScriptValidationResult(
        code_sha256=compute_code_sha256(code),
        imports_used=tuple(sorted(imports_used)),
        ast_node_count=node_count,
    )
