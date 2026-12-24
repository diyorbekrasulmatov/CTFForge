"""Bounded AST-walking pure-data Python interpreter for offline CTF helper scripts.

Never compiles or runs user code as CPython bytecode (zero eval/exec, zero raw stdlib
module objects, zero generator frames, zero filesystem or network APIs). Invoked inside
an isolated `python3 -I -S -B` subprocess by `backend/runner/executor.py`.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import collections
import hashlib
import hmac
import html
import itertools
import json
import math
import operator
import re
import string
import struct
import sys
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Callable

# Allow standalone execution under `python3 -I -S -B interpreter.py` where `backend/` is not on sys.path.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from engines.scripts.validator import (  # noqa: E402
    MAX_SCRIPT_INPUT_BYTES,
    ScriptPolicyError,
    validate_safe_python_script,
)

MAX_STEPS = 100_000
MAX_CALL_DEPTH = 32
MAX_CONTAINER_LEN = 65_536
MAX_REPEAT_BYTES = 2_097_152
MAX_POW_BITS = 16_384
MAX_OUTPUT_CHARS = 65_536
_SAFE_FORMAT_SPEC_RE = re.compile(r"^[<>^]?0?[0-9]{0,3}(?:\.[0-9]{1,2})?[xXbodfs]?$")
_SAFE_CODECS = frozenset({"rot_13", "rot-13", "utf-8", "utf8", "ascii", "latin-1", "latin1"})


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


class _ReturnSignal(Exception):
    def __init__(self, value: Any) -> None:
        self.value = value


class _ModuleFacade:
    """Frozen pure-function namespace exposing ONLY explicitly allowlisted callables/constants."""

    __slots__ = ("_name", "_members")

    def __init__(self, name: str, members: dict[str, Any]) -> None:
        self._name = name
        self._members = dict(members)

    def get_member(self, attr: str) -> Any:
        if attr not in self._members:
            raise ScriptPolicyError(f"Attribute '{attr}' is not allowed on module '{self._name}'")
        return self._members[attr]


class _HashDigestFacade:
    """Minimal safe wrapper around a hashlib digest object."""

    __slots__ = ("_h",)

    def __init__(self, h: Any) -> None:
        self._h = h

    def hexdigest(self) -> str:
        return str(self._h.hexdigest())

    def digest(self) -> bytes:
        return bytes(self._h.digest())

    def update(self, data: bytes) -> None:
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_REPEAT_BYTES:
            raise ScriptPolicyError("hash update requires bounded bytes")
        self._h.update(data)


class _ReMatchFacade:
    """Minimal safe wrapper around a re.Match object."""

    __slots__ = ("_m",)

    def __init__(self, m: re.Match[Any]) -> None:
        self._m = m

    def group(self, idx: int = 0) -> Any:
        return self._m.group(idx)

    def groups(self) -> tuple[Any, ...]:
        return self._m.groups()

    def span(self, idx: int = 0) -> tuple[int, int]:
        return self._m.span(idx)


class _UserFunction:
    __slots__ = ("name", "params", "defaults", "body", "closure", "is_expr")

    def __init__(
        self,
        name: str,
        params: list[str],
        defaults: list[Any],
        body: Any,
        closure: dict[str, Any],
        *,
        is_expr: bool = False,
    ) -> None:
        self.name = name
        self.params = params
        self.defaults = defaults
        self.body = body
        self.closure = closure
        self.is_expr = is_expr


def _safe_zlib_decompress(data: bytes, wbits: int = zlib.MAX_WBITS) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_REPEAT_BYTES:
        raise ScriptPolicyError("zlib input must be bounded bytes")
    obj = zlib.decompressobj(wbits)
    out = obj.decompress(bytes(data), MAX_REPEAT_BYTES + 1)
    if len(out) > MAX_REPEAT_BYTES or obj.unconsumed_tail:
        raise ScriptPolicyError("zlib output exceeds 2 MiB safety cap")
    return out


def _safe_codecs_encode(obj: Any, encoding: str = "utf-8") -> Any:
    if not isinstance(encoding, str) or encoding.lower() not in _SAFE_CODECS:
        raise ScriptPolicyError("Unsupported codec")
    if isinstance(obj, str) and len(obj) > MAX_REPEAT_BYTES:
        raise ScriptPolicyError("Codec input exceeds limit")
    return codecs.encode(obj, encoding)


def _safe_codecs_decode(obj: Any, encoding: str = "utf-8") -> Any:
    if not isinstance(encoding, str) or encoding.lower() not in _SAFE_CODECS:
        raise ScriptPolicyError("Unsupported codec")
    if isinstance(obj, (bytes, bytearray, str)) and len(obj) > MAX_REPEAT_BYTES:
        raise ScriptPolicyError("Codec input exceeds limit")
    return codecs.decode(obj, encoding)


def _safe_re_findall(pattern: Any, text: Any) -> list[Any]:
    if len(pattern) > 256 or len(text) > 131_072:
        raise ScriptPolicyError("Regex pattern or input exceeds limit")
    return re.findall(pattern, text)[:1000]


def _safe_re_search(pattern: Any, text: Any) -> _ReMatchFacade | None:
    if len(pattern) > 256 or len(text) > 131_072:
        raise ScriptPolicyError("Regex pattern or input exceeds limit")
    m = re.search(pattern, text)
    return _ReMatchFacade(m) if m is not None else None


def _safe_re_sub(pattern: Any, repl: Any, text: Any, count: int = 0) -> Any:
    if not isinstance(repl, (str, bytes)):
        raise ScriptPolicyError("re.sub replacement must be str or bytes")
    if len(pattern) > 256 or len(text) > 131_072:
        raise ScriptPolicyError("Regex pattern or input exceeds limit")
    return re.sub(pattern, repl, text, count=count)


def _safe_struct_pack(fmt: str, *vals: Any) -> bytes:
    if not isinstance(fmt, str) or len(fmt) > 64 or struct.calcsize(fmt) > 65_536:
        raise ScriptPolicyError("struct format exceeds limit")
    return struct.pack(fmt, *vals)


def _safe_struct_unpack(fmt: str, buf: bytes) -> tuple[Any, ...]:
    if not isinstance(fmt, str) or len(fmt) > 64 or struct.calcsize(fmt) > 65_536:
        raise ScriptPolicyError("struct format exceeds limit")
    return struct.unpack(fmt, buf)


def _safe_itertools_bounded(fn: Callable[..., Any]) -> Callable[..., list[Any]]:
    def _wrapped(*args: Any, **kwargs: Any) -> list[Any]:
        out: list[Any] = []
        for idx, item in enumerate(fn(*args, **kwargs)):
            if idx >= MAX_CONTAINER_LEN:
                raise ScriptPolicyError("Iterator exceeded safety item limit")
            out.append(item)
        return out

    return _wrapped


def _build_facades() -> dict[str, _ModuleFacade]:
    return {
        "base64": _ModuleFacade(
            "base64",
            {
                "b64encode": base64.b64encode,
                "b64decode": base64.b64decode,
                "urlsafe_b64encode": base64.urlsafe_b64encode,
                "urlsafe_b64decode": base64.urlsafe_b64decode,
                "b32encode": base64.b32encode,
                "b32decode": base64.b32decode,
                "b16encode": base64.b16encode,
                "b16decode": base64.b16decode,
                "b85encode": base64.b85encode,
                "b85decode": base64.b85decode,
            },
        ),
        "binascii": _ModuleFacade(
            "binascii",
            {"hexlify": binascii.hexlify, "unhexlify": binascii.unhexlify, "crc32": binascii.crc32},
        ),
        "codecs": _ModuleFacade(
            "codecs",
            {"encode": _safe_codecs_encode, "decode": _safe_codecs_decode},
        ),
        "collections": _ModuleFacade(
            "collections",
            {"Counter": lambda seq=(): dict(collections.Counter(seq))},
        ),
        "hashlib": _ModuleFacade(
            "hashlib",
            {
                "md5": lambda b=b"": _HashDigestFacade(hashlib.md5(b)),
                "sha1": lambda b=b"": _HashDigestFacade(hashlib.sha1(b)),
                "sha256": lambda b=b"": _HashDigestFacade(hashlib.sha256(b)),
                "sha384": lambda b=b"": _HashDigestFacade(hashlib.sha384(b)),
                "sha512": lambda b=b"": _HashDigestFacade(hashlib.sha512(b)),
            },
        ),
        "hmac": _ModuleFacade("hmac", {"digest": hmac.digest}),
        "html": _ModuleFacade("html", {"escape": html.escape, "unescape": html.unescape}),
        "itertools": _ModuleFacade(
            "itertools",
            {
                "islice": _safe_itertools_bounded(itertools.islice),
                "cycle": lambda seq: _safe_itertools_bounded(itertools.islice)(itertools.cycle(seq), 1024),
                "repeat": lambda obj, times=1: [obj] * min(int(times), MAX_CONTAINER_LEN),
                "product": _safe_itertools_bounded(itertools.product),
                "permutations": _safe_itertools_bounded(itertools.permutations),
                "combinations": _safe_itertools_bounded(itertools.combinations),
            },
        ),
        "json": _ModuleFacade(
            "json",
            {
                "loads": lambda s: json.loads(s) if len(s) <= MAX_REPEAT_BYTES else (_ for _ in ()).throw(ScriptPolicyError("JSON too large")),
                "dumps": lambda obj, indent=None, sort_keys=False: json.dumps(obj, indent=indent, sort_keys=sort_keys),
            },
        ),
        "math": _ModuleFacade(
            "math",
            {
                "gcd": math.gcd,
                "lcm": math.lcm,
                "isqrt": math.isqrt,
                "floor": math.floor,
                "ceil": math.ceil,
                "log": math.log,
                "log2": math.log2,
                "sqrt": math.sqrt,
                "comb": math.comb,
                "perm": math.perm,
            },
        ),
        "re": _ModuleFacade(
            "re",
            {"findall": _safe_re_findall, "search": _safe_re_search, "sub": _safe_re_sub},
        ),
        "string": _ModuleFacade(
            "string",
            {
                "ascii_lowercase": string.ascii_lowercase,
                "ascii_uppercase": string.ascii_uppercase,
                "ascii_letters": string.ascii_letters,
                "digits": string.digits,
                "hexdigits": string.hexdigits,
                "printable": string.printable,
            },
        ),
        "struct": _ModuleFacade(
            "struct",
            {"pack": _safe_struct_pack, "unpack": _safe_struct_unpack, "calcsize": struct.calcsize},
        ),
        "urllib.parse": _ModuleFacade(
            "urllib.parse",
            {
                "quote": urllib.parse.quote,
                "unquote": urllib.parse.unquote,
                "quote_plus": urllib.parse.quote_plus,
                "unquote_plus": urllib.parse.unquote_plus,
            },
        ),
        "zlib": _ModuleFacade(
            "zlib",
            {"compress": zlib.compress, "decompress": _safe_zlib_decompress},
        ),
    }


_SAFE_METHODS: dict[type, frozenset[str]] = {
    str: frozenset(
        {
            "split", "rsplit", "splitlines", "join", "strip", "lstrip", "rstrip",
            "lower", "upper", "title", "replace", "encode", "startswith", "endswith",
            "find", "rfind", "index", "count", "zfill", "ljust", "rjust",
            "isdigit", "isalpha", "isalnum", "isascii", "isprintable", "isspace",
            "removeprefix", "removesuffix", "partition",
        }
    ),
    bytes: frozenset(
        {
            "decode", "hex", "split", "rsplit", "splitlines", "join", "strip",
            "lstrip", "rstrip", "lower", "upper", "replace", "startswith", "endswith",
            "find", "rfind", "count", "removeprefix", "removesuffix",
        }
    ),
    bytearray: frozenset(
        {"decode", "hex", "append", "extend", "pop", "clear", "reverse", "count", "find"}
    ),
    list: frozenset({"append", "extend", "insert", "pop", "remove", "clear", "index", "count", "sort", "reverse", "copy"}),
    dict: frozenset({"get", "keys", "values", "items", "pop", "update", "setdefault", "clear", "copy"}),
    set: frozenset({"add", "discard", "remove", "union", "intersection", "difference", "issubset", "issuperset", "clear", "copy"}),
    tuple: frozenset({"count", "index"}),
    int: frozenset({"to_bytes", "bit_length", "bit_count"}),
    _HashDigestFacade: frozenset({"hexdigest", "digest", "update"}),
    _ReMatchFacade: frozenset({"group", "groups", "span"}),
}

_SAFE_TYPE_METHODS: dict[type, frozenset[str]] = {
    bytes: frozenset({"fromhex"}),
    bytearray: frozenset({"fromhex"}),
    int: frozenset({"from_bytes"}),
}

_BIN_OPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
}

_UNARY_OPS: dict[type[ast.unaryop], Callable[[Any], Any]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
    ast.Invert: operator.invert,
}


class SafeAstInterpreter:
    def __init__(self, input_bytes: bytes) -> None:
        self.steps = 0
        self.call_depth = 0
        self.output_chars = 0
        self.facades = _build_facades()
        self.builtins: dict[str, Any] = {
            "INPUT_BYTES": input_bytes,
            "INPUT_TEXT": input_bytes.decode("utf-8", errors="replace"),
            "print": self._safe_print,
            "len": len,
            "range": self._safe_range,
            "enumerate": lambda seq, start=0: list(enumerate(seq, start)),
            "zip": lambda *seqs: list(zip(*seqs)),
            "map": self._safe_map,
            "filter": self._safe_filter,
            "sum": sum,
            "min": min,
            "max": max,
            "abs": abs,
            "pow": self._safe_pow,
            "divmod": divmod,
            "round": round,
            "chr": chr,
            "ord": ord,
            "hex": hex,
            "bin": bin,
            "oct": oct,
            "int": int,
            "float": float,
            "str": str,
            "bytes": bytes,
            "bytearray": bytearray,
            "bool": bool,
            "list": list,
            "tuple": tuple,
            "dict": dict,
            "set": set,
            "sorted": sorted,
            "reversed": lambda seq: list(reversed(seq)),
            "any": any,
            "all": all,
            "isinstance": self._safe_isinstance,
            "True": True,
            "False": False,
            "None": None,
        }

    def _tick(self, cost: int = 1) -> None:
        self.steps += cost
        if self.steps > MAX_STEPS:
            raise ScriptPolicyError(f"Execution exceeded step budget ({MAX_STEPS})")

    def _safe_print(self, *args: Any, sep: str = " ", end: str = "\n") -> None:
        text = str(sep).join(str(a) for a in args) + str(end)
        if self.output_chars + len(text) > MAX_OUTPUT_CHARS:
            remaining = max(0, MAX_OUTPUT_CHARS - self.output_chars)
            if remaining:
                sys.stdout.write(text[:remaining])
            self.output_chars = MAX_OUTPUT_CHARS
            raise ScriptPolicyError("Output exceeded 64 KiB cap")
        self.output_chars += len(text)
        sys.stdout.write(text)

    def _safe_range(self, *args: Any) -> list[int]:
        r = range(*args)
        if len(r) > MAX_CONTAINER_LEN:
            raise ScriptPolicyError(f"range() exceeds limit ({MAX_CONTAINER_LEN})")
        return list(r)

    def _safe_pow(self, base: Any, exp: Any, mod: Any = None) -> Any:
        if mod is not None:
            return pow(base, exp, mod)
        if isinstance(base, int) and isinstance(exp, int):
            if exp > 0 and base not in (-1, 0, 1) and base.bit_length() * exp > MAX_POW_BITS:
                raise ScriptPolicyError("Exponentiation exceeds bit-length safety cap")
        return pow(base, exp)

    def _safe_isinstance(self, obj: Any, cls: Any) -> bool:
        allowed = (int, float, str, bytes, bytearray, bool, list, tuple, dict, set)
        if isinstance(cls, tuple):
            if not all(c in allowed for c in cls):
                raise ScriptPolicyError("isinstance restricted to primitive types")
            return isinstance(obj, cls)
        if cls not in allowed:
            raise ScriptPolicyError("isinstance restricted to primitive types")
        return isinstance(obj, cls)

    def _safe_map(self, fn: Any, seq: Any) -> list[Any]:
        out: list[Any] = []
        for idx, item in enumerate(seq):
            self._tick()
            if idx >= MAX_CONTAINER_LEN:
                raise ScriptPolicyError("map() exceeded item cap")
            out.append(self._call_obj(fn, [item], {}))
        return out

    def _safe_filter(self, fn: Any, seq: Any) -> list[Any]:
        out: list[Any] = []
        for idx, item in enumerate(seq):
            self._tick()
            if idx >= MAX_CONTAINER_LEN:
                raise ScriptPolicyError("filter() exceeded item cap")
            keep = bool(item) if fn is None else bool(self._call_obj(fn, [item], {}))
            if keep:
                out.append(item)
        return out

    def run(self, code: str) -> None:
        validate_safe_python_script(code)
        tree = ast.parse(code, filename="safe_script.py", mode="exec")
        env: dict[str, Any] = {}
        self._exec_block(tree.body, env)

    def _exec_block(self, stmts: list[ast.stmt], env: dict[str, Any]) -> None:
        for stmt in stmts:
            self._tick()
            self._exec_stmt(stmt, env)

    def _assign_target(self, target: ast.expr, value: Any, env: dict[str, Any]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            seq = list(value)
            if len(seq) != len(target.elts):
                raise ValueError("Unpacking length mismatch")
            for sub_t, sub_v in zip(target.elts, seq):
                self._assign_target(sub_t, sub_v, env)
        elif isinstance(target, ast.Subscript):
            container = self._eval_expr(target.value, env)
            key = self._eval_expr(target.slice, env)
            if not isinstance(container, (list, dict, bytearray)):
                raise ScriptPolicyError("Item assignment only allowed on list, dict, or bytearray")
            container[key] = value
        else:
            raise ScriptPolicyError(f"Unsupported assignment target: {type(target).__name__}")

    def _exec_stmt(self, stmt: ast.stmt, env: dict[str, Any]) -> None:
        if isinstance(stmt, ast.Pass):
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, env)
            return
        if isinstance(stmt, ast.Assign):
            val = self._eval_expr(stmt.value, env)
            for tgt in stmt.targets:
                self._assign_target(tgt, val, env)
            return
        if isinstance(stmt, ast.AugAssign):
            cur = self._eval_expr(stmt.target, env)
            rhs = self._eval_expr(stmt.value, env)
            updated = self._apply_binop(stmt.op, cur, rhs)
            self._assign_target(stmt.target, updated, env)
            return
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                facade = self.facades[alias.name]
                if alias.asname:
                    env[alias.asname] = facade
                elif "." in alias.name:
                    top, sub = alias.name.split(".", 1)
                    env[top] = _ModuleFacade(top, {sub: facade})
                else:
                    env[alias.name] = facade
            return
        if isinstance(stmt, ast.ImportFrom):
            assert stmt.module is not None
            facade = self.facades[stmt.module]
            for alias in stmt.names:
                env[alias.asname or alias.name] = facade.get_member(alias.name)
            return
        if isinstance(stmt, ast.If):
            branch = stmt.body if self._eval_expr(stmt.test, env) else stmt.orelse
            self._exec_block(branch, env)
            return
        if isinstance(stmt, ast.For):
            iterable = self._eval_expr(stmt.iter, env)
            broke = False
            for idx, item in enumerate(iterable):
                self._tick()
                if idx >= MAX_CONTAINER_LEN:
                    raise ScriptPolicyError("Loop iteration cap exceeded")
                self._assign_target(stmt.target, item, env)
                try:
                    self._exec_block(stmt.body, env)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke and stmt.orelse:
                self._exec_block(stmt.orelse, env)
            return
        if isinstance(stmt, ast.While):
            broke = False
            while self._eval_expr(stmt.test, env):
                self._tick()
                try:
                    self._exec_block(stmt.body, env)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke and stmt.orelse:
                self._exec_block(stmt.orelse, env)
            return
        if isinstance(stmt, ast.Break):
            raise _BreakSignal()
        if isinstance(stmt, ast.Continue):
            raise _ContinueSignal()
        if isinstance(stmt, ast.Return):
            val = self._eval_expr(stmt.value, env) if stmt.value is not None else None
            raise _ReturnSignal(val)
        if isinstance(stmt, ast.FunctionDef):
            params = [a.arg for a in stmt.args.args]
            defaults = [self._eval_expr(d, env) for d in stmt.args.defaults]
            env[stmt.name] = _UserFunction(stmt.name, params, defaults, stmt.body, env)
            return
        raise ScriptPolicyError(f"Unsupported statement: {type(stmt).__name__}")

    def _apply_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Pow):
            return self._safe_pow(left, right)
        if isinstance(op, ast.Mult):
            if isinstance(left, (str, bytes, bytearray, list, tuple)) and isinstance(right, int):
                if len(left) * max(0, right) > MAX_REPEAT_BYTES:
                    raise ScriptPolicyError("Sequence repetition exceeds safety cap")
            if isinstance(right, (str, bytes, bytearray, list, tuple)) and isinstance(left, int):
                if len(right) * max(0, left) > MAX_REPEAT_BYTES:
                    raise ScriptPolicyError("Sequence repetition exceeds safety cap")
        if isinstance(op, ast.LShift) and isinstance(right, int) and right > MAX_POW_BITS:
            raise ScriptPolicyError("Bit shift exceeds safety cap")
        return _BIN_OPS[type(op)](left, right)

    def _call_obj(self, fn: Any, args: list[Any], kwargs: dict[str, Any]) -> Any:
        if isinstance(fn, _UserFunction):
            if self.call_depth >= MAX_CALL_DEPTH:
                raise ScriptPolicyError(f"Recursion depth exceeded ({MAX_CALL_DEPTH})")
            local_env = dict(fn.closure)
            n_req = len(fn.params) - len(fn.defaults)
            for idx, pname in enumerate(fn.params):
                if idx < len(args):
                    local_env[pname] = args[idx]
                elif pname in kwargs:
                    local_env[pname] = kwargs[pname]
                elif idx >= n_req:
                    local_env[pname] = fn.defaults[idx - n_req]
                else:
                    raise TypeError(f"{fn.name}() missing argument '{pname}'")
            self.call_depth += 1
            try:
                if fn.is_expr:
                    return self._eval_expr(fn.body, local_env)
                try:
                    self._exec_block(fn.body, local_env)
                except _ReturnSignal as ret:
                    return ret.value
                return None
            finally:
                self.call_depth -= 1
        if callable(fn):
            return fn(*args, **kwargs)
        raise ScriptPolicyError("Object is not callable")

    def _eval_comprehensions(
        self,
        generators: list[ast.comprehension],
        env: dict[str, Any],
        emit: Callable[[dict[str, Any]], None],
        depth: int = 0,
    ) -> None:
        if depth == len(generators):
            emit(env)
            return
        gen = generators[depth]
        seq = self._eval_expr(gen.iter, env)
        for idx, item in enumerate(seq):
            self._tick()
            if idx >= MAX_CONTAINER_LEN:
                raise ScriptPolicyError("Comprehension exceeded safety limit")
            sub_env = dict(env)
            self._assign_target(gen.target, item, sub_env)
            if all(self._eval_expr(cond, sub_env) for cond in gen.ifs):
                self._eval_comprehensions(generators, sub_env, emit, depth + 1)

    def _eval_expr(self, expr: ast.expr, env: dict[str, Any]) -> Any:
        self._tick()
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            if expr.id in env:
                return env[expr.id]
            if expr.id in self.builtins:
                return self.builtins[expr.id]
            raise NameError(f"name '{expr.id}' is not defined")
        if isinstance(expr, ast.List):
            items: list[Any] = []
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    items.extend(self._eval_expr(e.value, env))
                else:
                    items.append(self._eval_expr(e, env))
            return items
        if isinstance(expr, ast.Tuple):
            items = []
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    items.extend(self._eval_expr(e.value, env))
                else:
                    items.append(self._eval_expr(e, env))
            return tuple(items)
        if isinstance(expr, ast.Set):
            return {self._eval_expr(e, env) for e in expr.elts}
        if isinstance(expr, ast.Dict):
            out: dict[Any, Any] = {}
            for k, v in zip(expr.keys, expr.values):
                if k is None:
                    out.update(self._eval_expr(v, env))
                else:
                    out[self._eval_expr(k, env)] = self._eval_expr(v, env)
            return out
        if isinstance(expr, ast.BinOp):
            return self._apply_binop(expr.op, self._eval_expr(expr.left, env), self._eval_expr(expr.right, env))
        if isinstance(expr, ast.UnaryOp):
            return _UNARY_OPS[type(expr.op)](self._eval_expr(expr.operand, env))
        if isinstance(expr, ast.BoolOp):
            if isinstance(expr.op, ast.And):
                val: Any = True
                for v in expr.values:
                    val = self._eval_expr(v, env)
                    if not val:
                        return val
                return val
            val = False
            for v in expr.values:
                val = self._eval_expr(v, env)
                if val:
                    return val
            return val
        if isinstance(expr, ast.Compare):
            left = self._eval_expr(expr.left, env)
            for op, comp in zip(expr.ops, expr.comparators):
                right = self._eval_expr(comp, env)
                ok = (
                    left == right if isinstance(op, ast.Eq)
                    else left != right if isinstance(op, ast.NotEq)
                    else left < right if isinstance(op, ast.Lt)
                    else left <= right if isinstance(op, ast.LtE)
                    else left > right if isinstance(op, ast.Gt)
                    else left >= right if isinstance(op, ast.GtE)
                    else left is right if isinstance(op, ast.Is)
                    else left is not right if isinstance(op, ast.IsNot)
                    else left in right if isinstance(op, ast.In)
                    else left not in right
                )
                if not ok:
                    return False
                left = right
            return True
        if isinstance(expr, ast.IfExp):
            return self._eval_expr(expr.body, env) if self._eval_expr(expr.test, env) else self._eval_expr(expr.orelse, env)
        if isinstance(expr, ast.Subscript):
            container = self._eval_expr(expr.value, env)
            if isinstance(expr.slice, ast.Slice):
                lo = self._eval_expr(expr.slice.lower, env) if expr.slice.lower else None
                hi = self._eval_expr(expr.slice.upper, env) if expr.slice.upper else None
                st = self._eval_expr(expr.slice.step, env) if expr.slice.step else None
                return container[slice(lo, hi, st)]
            return container[self._eval_expr(expr.slice, env)]
        if isinstance(expr, ast.Attribute):
            obj = self._eval_expr(expr.value, env)
            attr = expr.attr
            if isinstance(obj, _ModuleFacade):
                return obj.get_member(attr)
            if isinstance(obj, type):
                allowed_cls = _SAFE_TYPE_METHODS.get(obj, frozenset())
                if attr in allowed_cls:
                    return getattr(obj, attr)
                raise ScriptPolicyError(f"Attribute '{attr}' is not allowed on type")
            allowed_inst = _SAFE_METHODS.get(type(obj), frozenset())
            if attr in allowed_inst:
                return getattr(obj, attr)
            raise ScriptPolicyError(f"Attribute '{attr}' is not allowed on '{type(obj).__name__}'")
        if isinstance(expr, ast.Call):
            fn = self._eval_expr(expr.func, env)
            args: list[Any] = []
            for a in expr.args:
                if isinstance(a, ast.Starred):
                    args.extend(self._eval_expr(a.value, env))
                else:
                    args.append(self._eval_expr(a, env))
            kwargs: dict[str, Any] = {}
            for kw in expr.keywords:
                if kw.arg is None:
                    kwargs.update(self._eval_expr(kw.value, env))
                else:
                    kwargs[kw.arg] = self._eval_expr(kw.value, env)
            return self._call_obj(fn, args, kwargs)
        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            for part in expr.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    parts.append(part.value)
                elif isinstance(part, ast.FormattedValue):
                    val = self._eval_expr(part.value, env)
                    spec = ""
                    if part.format_spec is not None:
                        spec = str(self._eval_expr(part.format_spec, env))
                        if not _SAFE_FORMAT_SPEC_RE.fullmatch(spec):
                            raise ScriptPolicyError("Unsupported f-string format specification")
                    parts.append(format(val, spec) if spec else str(val))
                else:
                    raise ScriptPolicyError("Unsupported f-string segment")
            return "".join(parts)
        if isinstance(expr, (ast.ListComp, ast.GeneratorExp)):
            res_list: list[Any] = []
            self._eval_comprehensions(expr.generators, env, lambda e: res_list.append(self._eval_expr(expr.elt, e)))
            return res_list
        if isinstance(expr, ast.SetComp):
            res_set: set[Any] = set()
            self._eval_comprehensions(expr.generators, env, lambda e: res_set.add(self._eval_expr(expr.elt, e)))
            return res_set
        if isinstance(expr, ast.DictComp):
            res_dict: dict[Any, Any] = {}

            def _emit_kv(e: dict[str, Any]) -> None:
                res_dict[self._eval_expr(expr.key, e)] = self._eval_expr(expr.value, e)

            self._eval_comprehensions(expr.generators, env, _emit_kv)
            return res_dict
        if isinstance(expr, ast.Lambda):
            params = [a.arg for a in expr.args.args]
            defaults = [self._eval_expr(d, env) for d in expr.args.defaults]
            return _UserFunction("<lambda>", params, defaults, expr.body, env, is_expr=True)
        raise ScriptPolicyError(f"Unsupported expression: {type(expr).__name__}")


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Usage: interpreter.py <script_path> <input_path>\n")
        return 2
    code = Path(sys.argv[1]).read_text(encoding="utf-8")
    input_bytes = Path(sys.argv[2]).read_bytes()[:MAX_SCRIPT_INPUT_BYTES]
    try:
        SafeAstInterpreter(input_bytes).run(code)
    except ScriptPolicyError as exc:
        sys.stderr.write(f"PolicyError: {exc}\n")
        return 1
    except Exception as exc:
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
