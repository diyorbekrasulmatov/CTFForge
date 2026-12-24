"""Textbook RSA inspection and bounded deterministic CTF RSA attacks."""

from __future__ import annotations

import math
import random
import time
from collections import Counter
from typing import Any

from Crypto.Util.number import isPrime

_MAX_INT_DIGITS = 4096
_MAX_INT_BITS = 8_192
_RSA_ATTACK_BUDGET_SECONDS = 1.5
_MAX_POLLARD_RHO_BITS = 2_048
_MAX_FERMAT_LARGE_MODULUS_ITERATIONS = 1_000


class _RsaBudgetExceededError(TimeoutError):
    """Internal sentinel raised when an RSA attack exceeds its cooperative monotonic budget."""


def parse_big_int(
    value: str | int | None,
    field_name: str,
    *,
    min_value: int | None = None,
    max_bits: int = _MAX_INT_BITS,
) -> int:
    """Parse decimal or 0x-prefixed hexadecimal integer with strict size and sign bounds."""
    if value is None or isinstance(value, bool) or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"Missing or invalid integer parameter '{field_name}'")

    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        cleaned = value.strip().replace("_", "")
        if len(cleaned) > _MAX_INT_DIGITS:
            raise ValueError(f"Parameter '{field_name}' exceeds {_MAX_INT_DIGITS} digits/characters")
        if cleaned.startswith(("0x", "0X", "-0x", "-0X")):
            parsed = int(cleaned, 16)
        else:
            parsed = int(cleaned, 10)
    else:
        raise ValueError(f"Parameter '{field_name}' must be an integer or numeric string")

    if parsed.bit_length() > max_bits:
        raise ValueError(f"Parameter '{field_name}' exceeds maximum bit length ({max_bits} bits)")
    if min_value is not None and parsed < min_value:
        raise ValueError(f"Parameter '{field_name}' must be >= {min_value}")
    return parsed


def parse_optional_big_int(
    value: str | int | None,
    field_name: str,
    *,
    min_value: int | None = None,
    max_bits: int = _MAX_INT_BITS,
) -> int | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return parse_big_int(value, field_name, min_value=min_value, max_bits=max_bits)


def integer_nth_root(
    val: int,
    k: int,
    *,
    deadline: float | None = None,
) -> tuple[int, bool]:
    """Compute floor(val ** (1/k)) exactly using integer Newton iteration."""
    if val < 0:
        raise ValueError("Cannot extract root of negative integer")
    if k <= 0:
        raise ValueError("Root exponent k must be >= 1")
    if val in (0, 1):
        return val, True
    if k == 1:
        return val, True
    if k == 2:
        root = math.isqrt(val)
        return root, (root * root == val)

    # Initial power-of-two upper bound >= floor(val ** (1/k))
    x = 1 << ((val.bit_length() + k - 1) // k)
    k_minus_1 = k - 1
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("RSA integer root computation exceeded cooperative CPU budget")
        x_next = (k_minus_1 * x + val // (x**k_minus_1)) // k
        if x_next >= x:
            break
        x = x_next

    while (x + 1) ** k <= val:
        if deadline is not None and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("RSA integer root computation exceeded cooperative CPU budget")
        x += 1
    while x**k > val:
        if deadline is not None and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("RSA integer root computation exceeded cooperative CPU budget")
        x -= 1
    return x, (x**k == val)


def continued_fraction(num: int, den: int, *, deadline: float | None = None) -> list[int]:
    """Return simple continued fraction expansion of num/den within cooperative budget."""
    cf: list[int] = []
    step = 0
    while den:
        if deadline is not None and (step & 255) == 0 and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("Continued fraction expansion exceeded cooperative CPU budget")
        q, r = divmod(num, den)
        cf.append(q)
        num, den = den, r
        step += 1
    return cf


def convergents_from_cf(cf: list[int]) -> list[tuple[int, int]]:
    """Yield convergents (k_i, d_i) from a continued fraction expansion."""
    convs: list[tuple[int, int]] = []
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        p = a * p1 + p0
        q = a * q1 + q0
        convs.append((p, q))
        p0, p1 = p1, p
        q0, q1 = q1, q
    return convs


def chinese_remainder_theorem(
    pairs: list[tuple[int, int]],
    *,
    deadline: float | None = None,
) -> tuple[int, int]:
    """Solve x ≡ r_i (mod n_i) for pairwise coprime moduli n_i."""
    prod = 1
    for _, n_i in pairs:
        if n_i <= 1:
            raise ValueError("All moduli must be > 1 for CRT")
        if deadline is not None and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("CRT modulus product exceeded cooperative CPU budget")
        prod *= n_i

    total = 0
    for r_i, n_i in pairs:
        if deadline is not None and time.monotonic() >= deadline:
            raise _RsaBudgetExceededError("CRT combination exceeded cooperative CPU budget")
        m_i = prod // n_i
        if math.gcd(m_i, n_i) != 1:
            raise ValueError("Broadcast moduli must be pairwise coprime for Håstad CRT attack")
        inv = pow(m_i, -1, n_i)
        total = (total + r_i * m_i * inv) % prod
    return total, prod


def _int_to_plaintext(m: int) -> dict[str, Any]:
    if m < 0:
        raise ValueError("Recovered integer cannot be negative")
    raw = b"\x00" if m == 0 else m.to_bytes((m.bit_length() + 7) // 8, "big")
    return {
        "m_int": str(m),
        "m_hex": raw.hex(),
        "m_utf8": raw.decode("utf-8", errors="replace"),
    }


def _bounded_split_factor(
    val: int,
    *,
    deadline: float,
) -> tuple[tuple[int, int] | None, bool]:
    """Attempt bounded factorization of a single composite cofactor within ``deadline``."""
    if val <= 3:
        return None, False
    if val % 2 == 0:
        return (2, val // 2), False
    root = math.isqrt(val)
    if root * root == val:
        return (root, root), False
    for idx, div in enumerate(range(3, min(100_000, root + 1), 2)):
        if (idx & 511) == 0 and time.monotonic() >= deadline:
            return None, True
        if val % div == 0:
            return (div, val // div), False
    if val.bit_length() > _MAX_POLLARD_RHO_BITS:
        return None, False
    rng = random.Random(0xC7F5A1)
    for _attempt in range(2):
        if time.monotonic() >= deadline:
            return None, True
        x = rng.randrange(2, val)
        y = x
        c_const = rng.randrange(1, val)
        d_gcd = 1
        for step in range(10_000):
            if (step & 63) == 0 and time.monotonic() >= deadline:
                return None, True
            x = (x * x + c_const) % val
            y = (y * y + c_const) % val
            y = (y * y + c_const) % val
            d_gcd = math.gcd(abs(x - y), val)
            if d_gcd > 1:
                break
        if 1 < d_gcd < val:
            return (d_gcd, val // d_gcd), False
    return None, False


def _bounded_factor_prime_list(
    n: int,
    initial_factors: list[int],
    *,
    deadline: float | None = None,
) -> tuple[list[int], bool, bool]:
    """Expand initial factors into prime powers when possible within cooperative CPU budget."""
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    queue = [f for f in initial_factors if f > 1]
    primes: list[int] = []
    composites: list[int] = []
    budget_exhausted = False

    while queue and (len(primes) + len(composites) + len(queue)) <= 16:
        if time.monotonic() >= eff_deadline:
            budget_exhausted = True
            break
        cur = queue.pop(0)
        if isPrime(cur):
            primes.append(cur)
            continue
        split, timed_out = _bounded_split_factor(cur, deadline=eff_deadline)
        if timed_out:
            budget_exhausted = True
            composites.append(cur)
            break
        if split is not None and split[0] > 1 and split[1] > 1 and split[0] * split[1] == cur:
            queue.append(split[0])
            queue.append(split[1])
        else:
            composites.append(cur)

    all_factors = sorted(primes + composites + queue)
    complete = (
        not budget_exhausted
        and len(composites) == 0
        and len(queue) == 0
        and len(all_factors) >= 1
        and math.prod(all_factors) == n
        and all(isPrime(f) for f in all_factors)
    )
    return all_factors, complete, budget_exhausted


def _euler_totient_from_primes(prime_factors: list[int]) -> int:
    """Compute exact phi(n) = prod(p_i^(k_i - 1) * (p_i - 1)) supporting prime powers & multi-prime n."""
    counts = Counter(prime_factors)
    phi = 1
    for prime, exp in counts.items():
        phi *= (prime ** (exp - 1)) * (prime - 1)
    return phi


def _finalize_factor_recovery(
    n: int,
    e: int,
    c: int | None,
    initial_factors: list[int],
    steps: list[str],
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Derive phi(n), d, and verified plaintext strictly from confirmed prime factorization."""
    factors, complete, budget_exhausted = _bounded_factor_prime_list(
        n, initial_factors, deadline=deadline
    )
    p_str = str(factors[0])
    q_str = str(factors[1]) if len(factors) == 2 else str(n // factors[0])

    if not complete:
        if budget_exhausted:
            steps.append(
                "Cooperative CPU time budget expired while verifying/expanding composite cofactors; "
                "cannot safely compute Euler's totient phi(n) or private exponent d."
            )
        else:
            steps.append(
                f"Found partial factorization {[str(f) for f in factors]}, but a composite cofactor remains unfactored; "
                "cannot safely compute Euler's totient phi(n) or private exponent d."
            )
        return {
            "succeeded": False,
            "factored": True,
            "prime_factorization_complete": False,
            "decryption_verified": False,
            "budget_exhausted": budget_exhausted,
            "factors": [str(f) for f in factors],
            "p": p_str,
            "q": q_str,
            "d": None,
            "derivation_steps": steps,
        }

    phi = _euler_totient_from_primes(factors)
    steps.append(
        f"Verified prime factorization {[str(f) for f in factors]} -> exact Euler totient phi(n)."
    )

    g = math.gcd(e, phi)
    if g != 1:
        steps.append(
            f"Factorization complete, but public exponent e={e} is not invertible modulo phi(n) (gcd={g})."
        )
        return {
            "succeeded": False,
            "factored": True,
            "prime_factorization_complete": True,
            "decryption_verified": False,
            "factors": [str(f) for f in factors],
            "p": p_str,
            "q": q_str,
            "d": None,
            "derivation_steps": steps,
        }

    d = pow(e, -1, phi)
    if c is None:
        return {
            "succeeded": True,
            "factored": True,
            "prime_factorization_complete": True,
            "decryption_verified": None,
            "factors": [str(f) for f in factors],
            "p": p_str,
            "q": q_str,
            "d": str(d),
            "derivation_steps": steps,
        }

    c_mod = c % n
    m_rec = pow(c_mod, d, n)
    verified = pow(m_rec, e, n) == c_mod
    if verified:
        steps.append("Verified recovered plaintext satisfies pow(m, e, n) == c mod n.")
    else:
        steps.append(
            "Verification failed: pow(m, e, n) != c mod n (plaintext is not uniquely invertible under non-coprime ciphertext or bad parameters)."
        )

    return {
        "succeeded": verified,
        "factored": True,
        "prime_factorization_complete": True,
        "decryption_verified": verified,
        "factors": [str(f) for f in factors],
        "p": p_str,
        "q": q_str,
        "d": str(d),
        **(_int_to_plaintext(m_rec) if verified else {}),
        "derivation_steps": steps,
    }


def _small_e_root_attack(
    n: int,
    e: int,
    c: int,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    steps = [f"Testing if (c mod n) + k*n is an exact e-th power for e={e} and k in [0..64]."]
    if e < 2 or e > 65537:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + ["Exponent e outside practical small-e root test range (2..65537)."],
        }
    c_mod = c % n
    max_k = 64 if e <= 17 else 0
    for k in range(0, max_k + 1):
        if time.monotonic() >= eff_deadline:
            return {
                "succeeded": False,
                "decryption_verified": False,
                "budget_exhausted": True,
                "derivation_steps": steps + ["Cooperative CPU time budget expired during small-e root search."],
            }
        val = c_mod + k * n
        try:
            root, exact = integer_nth_root(val, e, deadline=eff_deadline)
        except _RsaBudgetExceededError:
            return {
                "succeeded": False,
                "decryption_verified": False,
                "budget_exhausted": True,
                "derivation_steps": steps + ["Cooperative CPU time budget expired during small-e root search."],
            }
        if exact and root < n and pow(root, e, n) == c_mod:
            steps.append(f"Found exact integer {e}-th root at wrap offset k={k} and verified pow(m, e, n) == c mod n.")
            return {
                "succeeded": True,
                "decryption_verified": True,
                "wrap_offset_k": k,
                **_int_to_plaintext(root),
                "derivation_steps": steps,
            }
    return {
        "succeeded": False,
        "decryption_verified": False,
        "derivation_steps": steps + ["(c mod n) + k*n was not an exact e-th power with root < n for k in 0..64."],
    }


def _fermat_attack(
    n: int,
    e: int,
    c: int | None,
    max_iterations: int = 25_000,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    eff_iters = (
        min(max_iterations, _MAX_FERMAT_LARGE_MODULUS_ITERATIONS)
        if n.bit_length() > _MAX_POLLARD_RHO_BITS
        else max_iterations
    )
    steps = [f"Starting Fermat factorization on {n.bit_length()}-bit modulus n (budget={eff_iters} iterations)."]
    if n % 2 == 0:
        steps.append("Modulus is even: factor=2.")
        return _finalize_factor_recovery(n, e, c, [2, n // 2], steps, deadline=eff_deadline)

    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(eff_iters):
        if (i & 63) == 0 and time.monotonic() >= eff_deadline:
            return {
                "succeeded": False,
                "factored": False,
                "decryption_verified": False,
                "budget_exhausted": True,
                "derivation_steps": steps + ["Cooperative CPU time budget expired during Fermat factorization."],
            }
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1:
                steps.append(f"Converged in {i + 1} iterations: a={a}, b={b}, factors=({p}, {q}).")
                return _finalize_factor_recovery(n, e, c, [p, q], steps, deadline=eff_deadline)
        a += 1
    return {
        "succeeded": False,
        "factored": False,
        "decryption_verified": False,
        "derivation_steps": steps + [f"Did not find factors within {eff_iters} iterations (factors are not sufficiently close)."],
    }


def _trial_and_rho_attack(
    n: int,
    e: int,
    c: int | None,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    steps = ["Scanning small prime divisors up to 100,000, followed by bounded Pollard's rho (25,000 steps)."]
    if n <= 3:
        return {"succeeded": False, "factored": False, "decryption_verified": False, "derivation_steps": steps + ["Modulus too small."]}

    factor: int | None = None
    budget_exhausted = False
    if n % 2 == 0:
        factor = 2
        steps.append("Trial division found factor 2.")
    else:
        for idx, div in enumerate(range(3, min(100_000, math.isqrt(n) + 1), 2)):
            if (idx & 511) == 0 and time.monotonic() >= eff_deadline:
                budget_exhausted = True
                steps.append("Cooperative CPU time budget expired during small-prime trial division.")
                break
            if n % div == 0:
                factor = div
                steps.append(f"Trial division found small factor {div}.")
                break

    if factor is None and not budget_exhausted:
        if n.bit_length() > _MAX_POLLARD_RHO_BITS:
            steps.append(
                f"Skipped Pollard's rho because {n.bit_length()}-bit modulus exceeds the {_MAX_POLLARD_RHO_BITS}-bit synchronous safety cap."
            )
        else:
            rng = random.Random(0xC7F5)
            for attempt in range(3):
                if time.monotonic() >= eff_deadline:
                    budget_exhausted = True
                    steps.append("Cooperative CPU time budget expired during Pollard's rho.")
                    break
                x = rng.randrange(2, n)
                y = x
                c_const = rng.randrange(1, n)
                d_gcd = 1
                for step in range(25_000):
                    if (step & 63) == 0 and time.monotonic() >= eff_deadline:
                        budget_exhausted = True
                        steps.append("Cooperative CPU time budget expired during Pollard's rho.")
                        break
                    x = (x * x + c_const) % n
                    y = (y * y + c_const) % n
                    y = (y * y + c_const) % n
                    d_gcd = math.gcd(abs(x - y), n)
                    if d_gcd > 1:
                        break
                if budget_exhausted:
                    break
                if 1 < d_gcd < n:
                    factor = d_gcd
                    steps.append(f"Pollard's rho attempt #{attempt + 1} found non-trivial factor {factor}.")
                    break

    if factor is None or n % factor != 0:
        return {
            "succeeded": False,
            "factored": False,
            "decryption_verified": False,
            "budget_exhausted": budget_exhausted,
            "derivation_steps": steps + ["No small factor found within bounded trial division / Pollard's rho budget."],
        }

    return _finalize_factor_recovery(n, e, c, [factor, n // factor], steps, deadline=eff_deadline)


def _wiener_attack(
    n: int,
    e: int,
    c: int | None,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    steps = ["Expanding e/n as a continued fraction and testing convergents k/d against x^2 - ((n - phi + 1))x + n = 0."]
    try:
        cf = continued_fraction(e, n, deadline=eff_deadline)
    except _RsaBudgetExceededError:
        return {
            "succeeded": False,
            "factored": False,
            "decryption_verified": False,
            "budget_exhausted": True,
            "derivation_steps": steps + ["Cooperative CPU time budget expired during Wiener continued fraction expansion."],
        }
    convs = convergents_from_cf(cf)
    for idx, (k, d) in enumerate(convs):
        if (idx & 63) == 0 and time.monotonic() >= eff_deadline:
            return {
                "succeeded": False,
                "factored": False,
                "decryption_verified": False,
                "budget_exhausted": True,
                "derivation_steps": steps + ["Cooperative CPU time budget expired during Wiener convergent checks."],
            }
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root != disc:
            continue
        p = (b - root) // 2
        q = (b + root) // 2
        if p > 1 and q > 1 and p * q == n and isPrime(p) and isPrime(q):
            steps.append(f"Convergent #{idx} ({k}/{d}) yielded valid prime factorization p*q=n and private exponent d.")
            if c is None:
                return {
                    "succeeded": True,
                    "factored": True,
                    "prime_factorization_complete": True,
                    "decryption_verified": None,
                    "p": str(p),
                    "q": str(q),
                    "d": str(d),
                    "derivation_steps": steps,
                }
            c_mod = c % n
            m_rec = pow(c_mod, d, n)
            verified = pow(m_rec, e, n) == c_mod
            if not verified:
                steps.append("Verification failed: recovered m does not re-encrypt to c mod n.")
                return {
                    "succeeded": False,
                    "factored": True,
                    "prime_factorization_complete": True,
                    "decryption_verified": False,
                    "p": str(p),
                    "q": str(q),
                    "d": str(d),
                    "derivation_steps": steps,
                }
            steps.append("Verified recovered plaintext satisfies pow(m, e, n) == c mod n.")
            return {
                "succeeded": True,
                "factored": True,
                "prime_factorization_complete": True,
                "decryption_verified": True,
                "p": str(p),
                "q": str(q),
                "d": str(d),
                **_int_to_plaintext(m_rec),
                "derivation_steps": steps,
            }
    return {
        "succeeded": False,
        "factored": False,
        "decryption_verified": False,
        "derivation_steps": steps + ["No convergent recovered valid prime factors (d is likely >= (1/3)*n^(1/4))."],
    }


def _common_modulus_attack(n: int, e1: int, e2: int, c1: int, c2: int) -> dict[str, Any]:
    steps = [f"Checking gcd(e1={e1}, e2={e2}) and solving Bezout identity u*e1 + v*e2 = 1."]
    g = math.gcd(e1, e2)
    if g != 1:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + [f"gcd(e1, e2) = {g} != 1; standard common modulus requires coprime exponents."],
        }

    old_r, r = e1, e2
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    u, v = old_s, old_t
    steps.append(f"Bezout coefficients: u={u}, v={v} (u*e1 + v*e2 = 1).")

    c1_mod = c1 % n
    c2_mod = c2 % n
    if u < 0 and math.gcd(c1_mod, n) != 1:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + ["Negative Bezout coefficient requires c1 to be invertible modulo n."],
        }
    if v < 0 and math.gcd(c2_mod, n) != 1:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + ["Negative Bezout coefficient requires c2 to be invertible modulo n."],
        }

    term1 = pow(c1_mod, u, n) if u >= 0 else pow(pow(c1_mod, -1, n), -u, n)
    term2 = pow(c2_mod, v, n) if v >= 0 else pow(pow(c2_mod, -1, n), -v, n)
    m = (term1 * term2) % n
    steps.append("Computed candidate m ≡ (c1^u * c2^v) mod n.")

    if pow(m, e1, n) != c1_mod or pow(m, e2, n) != c2_mod:
        steps.append(
            "Verification failed: pow(m, e1, n) != c1 mod n or pow(m, e2, n) != c2 mod n "
            "(ciphertexts do not encrypt an identical unpadded message)."
        )
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps,
        }

    steps.append("Verified pow(m, e1, n) == c1 mod n and pow(m, e2, n) == c2 mod n.")
    return {
        "succeeded": True,
        "decryption_verified": True,
        **_int_to_plaintext(m),
        "derivation_steps": steps,
    }


def _hastad_broadcast_attack(
    e: int,
    raw_pairs: list[dict[str, Any]],
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + _RSA_ATTACK_BUDGET_SECONDS)
    if e < 2 or e > 17:
        raise ValueError("Håstad broadcast attack requires small public exponent e in 2..17")
    if len(raw_pairs) < e:
        raise ValueError(f"Håstad broadcast attack with e={e} requires at least {e} (n_i, c_i) pairs")

    pairs: list[tuple[int, int]] = []
    for idx, item in enumerate(raw_pairs[:e], start=1):
        if not isinstance(item, dict):
            raise ValueError(f"broadcast_pairs[{idx}] must be an object with 'n' and 'c'")
        n_i = parse_big_int(item.get("n"), f"pair[{idx}].n", min_value=2)
        c_i = parse_big_int(item.get("c"), f"pair[{idx}].c", min_value=0)
        pairs.append((c_i % n_i, n_i))

    steps = [f"Applying CRT across {len(pairs)} coprime moduli for exponent e={e}."]
    try:
        combined_c, combined_n = chinese_remainder_theorem(pairs, deadline=eff_deadline)
        root, exact = integer_nth_root(combined_c, e, deadline=eff_deadline)
    except _RsaBudgetExceededError:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "budget_exhausted": True,
            "derivation_steps": steps + ["Cooperative CPU time budget expired during Håstad CRT/root extraction."],
        }
    if not exact:
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + ["CRT solution is not an exact e-th power (messages may differ or include unique padding)."],
        }

    if not all(0 <= root < n_i and pow(root, e, n_i) == c_i for c_i, n_i in pairs):
        return {
            "succeeded": False,
            "decryption_verified": False,
            "derivation_steps": steps + [
                "Verification failed: extracted root does not satisfy 0 <= m < n_i and m^e ≡ c_i (mod n_i) across all broadcast pairs."
            ],
        }

    steps.append(
        f"CRT yielded C < prod(n_i) ({combined_n.bit_length()} bits); extracted exact {e}-th root and verified against every (n_i, c_i)."
    )
    return {
        "succeeded": True,
        "decryption_verified": True,
        **_int_to_plaintext(root),
        "derivation_steps": steps,
    }


def run_rsa_toolkit(
    attack: str,
    params: dict[str, Any],
    *,
    budget_seconds: float = _RSA_ATTACK_BUDGET_SECONDS,
) -> dict[str, Any]:
    """Execute bounded RSA parameter inspection or deterministic CTF attack."""
    atk = attack.strip().lower()
    deadline = time.monotonic() + max(0.05, budget_seconds)

    if atk == "hastad_broadcast":
        e = parse_big_int(params.get("e", 3), "e", min_value=2)
        raw_pairs = list(params.get("broadcast_pairs") or [])
        res = _hastad_broadcast_attack(e, raw_pairs, deadline=deadline)
        return {
            "attack": atk,
            **res,
            "explanation": "Reconstructs m^e mod prod(n_i) via Chinese Remainder Theorem when the same unpadded message is sent to >= e recipients.",
            "limitations": "Requires identical unpadded plaintext m < min(n_i) across >= e pairwise-coprime moduli.",
        }

    n = parse_big_int(params.get("n"), "n", min_value=2)
    e = parse_big_int(params.get("e", 65537), "e", min_value=1)
    c = parse_optional_big_int(params.get("c"), "c", min_value=0)

    if atk == "inspect_or_decrypt":
        p = parse_optional_big_int(params.get("p"), "p", min_value=2)
        q = parse_optional_big_int(params.get("q"), "q", min_value=2)
        d = parse_optional_big_int(params.get("d"), "d", min_value=1)
        m_plain = parse_optional_big_int(params.get("m"), "m", min_value=0)
        steps: list[str] = [f"Inspecting {n.bit_length()}-bit modulus n with e={e}."]
        findings: list[str] = []
        if n.bit_length() < 1024:
            findings.append(f"Weak key size: modulus is only {n.bit_length()} bits (< 2048 recommended).")
        if e <= 5:
            findings.append(f"Small public exponent e={e}: vulnerable to m^e < n and Håstad broadcast if unpadded.")

        if p is not None and q is None and n % p == 0:
            q = n // p
            steps.append("Derived cofactor q = n / p.")

        if p is not None and q is not None and d is None:
            if p * q != n:
                raise ValueError("Provided p * q does not equal n")
            rec = _finalize_factor_recovery(n, e, c, [p, q], steps, deadline=deadline)
            ct_out = str(pow(m_plain, e, n)) if m_plain is not None else None
            if m_plain is not None:
                rec["derivation_steps"].append("Encrypted m^e mod n.")
            return {
                "attack": atk,
                "modulus_bits": n.bit_length(),
                "security_indicators": findings,
                "ciphertext_c": ct_out,
                **rec,
                "explanation": "Computes RSA private key from confirmed prime factorization and verifies decrypted candidates.",
                "limitations": "Assumes raw integer textbook RSA without OAEP/PKCS#1 v1.5 unpadding.",
            }

        pt_info = None
        ct_out = None
        dec_verified: bool | None = None
        if d is not None and c is not None:
            c_mod = c % n
            m_rec = pow(c_mod, d, n)
            dec_verified = pow(m_rec, e, n) == c_mod
            pt_info = _int_to_plaintext(m_rec)
            steps.append(
                "Decrypted c^d mod n and verified pow(m, e, n) == c mod n."
                if dec_verified
                else "Decrypted c^d mod n, but pow(m, e, n) != c mod n (provided d may be incorrect for e and n)."
            )
        if m_plain is not None:
            ct_out = str(pow(m_plain, e, n))
            steps.append("Encrypted m^e mod n.")

        succeeded = (
            (dec_verified is True)
            or (c is None and d is not None)
            or (ct_out is not None and c is None)
        )
        return {
            "attack": atk,
            "succeeded": succeeded,
            "decryption_verified": dec_verified,
            "modulus_bits": n.bit_length(),
            "security_indicators": findings,
            "p": str(p) if p is not None else None,
            "q": str(q) if q is not None else None,
            "d": str(d) if d is not None else None,
            "ciphertext_c": ct_out,
            **(pt_info or {}),
            "derivation_steps": steps,
            "explanation": "Computes RSA modular exponentiation and verifies decrypted integer against ciphertext.",
            "limitations": "Assumes raw integer textbook RSA without OAEP/PKCS#1 v1.5 unpadding.",
        }

    if atk == "small_e_root":
        if c is None:
            raise ValueError("small_e_root requires ciphertext 'c'")
        res = _small_e_root_attack(n, e, c, deadline=deadline)
        return {
            "attack": atk,
            **res,
            "explanation": "Tests whether unpadded message satisfies m^e < n (or small wrap offset k*n) and verifies pow(m, e, n) == c mod n.",
            "limitations": "Fails whenever randomized padding (OAEP/PKCS#1) or large message length makes m^e >> n.",
        }

    if atk == "fermat":
        res = _fermat_attack(n, e, c, deadline=deadline)
        return {
            "attack": atk,
            **res,
            "explanation": "Exploits close or equal factors via n = a^2 - b^2, verifies primality before computing phi(n) (including prime powers p^2), and verifies plaintext.",
            "limitations": "Capped at 25,000 iterations (1,000 for >2048-bit moduli) and a 1.5s cooperative CPU budget; composite cofactors cannot yield a private key without complete prime factorization.",
        }

    if atk == "trial_division":
        res = _trial_and_rho_attack(n, e, c, deadline=deadline)
        return {
            "attack": atk,
            **res,
            "explanation": "Factors weak RSA moduli using bounded small-prime division (<=100,000) and Pollard's rho (<=2048-bit moduli, 25,000 steps), handling square and multi-prime moduli safely.",
            "limitations": "Bounded 1.5s cooperative CPU budget cannot factor strong primes; partial factorizations report discovered factors without claiming plaintext recovery.",
        }

    if atk == "wiener":
        res = _wiener_attack(n, e, c, deadline=deadline)
        return {
            "attack": atk,
            **res,
            "explanation": "Uses continued fraction convergents of e/n to recover private exponent d when d < (1/3)*n^(1/4), verifying prime factors and ciphertext match.",
            "limitations": "Applies only when private exponent d is exceptionally small (creating a correspondingly huge public exponent e).",
        }

    if atk == "common_modulus":
        e2 = parse_big_int(params.get("e2"), "e2", min_value=1)
        c2 = parse_big_int(params.get("c2"), "c2", min_value=0)
        if c is None:
            raise ValueError("common_modulus requires both c (c1) and c2")
        res = _common_modulus_attack(n, e, e2, c, c2)
        return {
            "attack": atk,
            **res,
            "explanation": "Recovers common unpadded message m under shared modulus n with coprime exponents e1, e2 and verifies m^e1 ≡ c1 and m^e2 ≡ c2 (mod n).",
            "limitations": "Requires identical unpadded plaintext m across both ciphertexts and gcd(e1, e2) == 1.",
        }

    raise ValueError(f"Unsupported RSA attack: {attack!r}")
