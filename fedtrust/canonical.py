"""Strict JSON parsing, canonical bytes, domain-separated digests and commitments."""
import hashlib
import json

MAX_INT = 2**53 - 1  # integers beyond this are ambiguous across JSON implementations
MAX_DEPTH = 32


class CanonicalError(ValueError):
    pass


def _check(v, depth=0):
    if depth > MAX_DEPTH:
        raise CanonicalError("nesting too deep")
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, int):
        if abs(v) > MAX_INT:
            raise CanonicalError("integer out of range")
    elif isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError as e:
            raise CanonicalError("lone surrogate") from e
    elif isinstance(v, list):
        for x in v:
            _check(x, depth + 1)
    elif isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise CanonicalError("non-string key")
            _check(k)
            _check(x, depth + 1)
    else:
        raise CanonicalError(f"type not allowed: {type(v).__name__}")


def canonical(v) -> bytes:
    """Sorted keys, fixed separators, no floats. A profile for this artifact, not full RFC 8785."""
    _check(v)
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise CanonicalError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject(tok):
    raise CanonicalError(f"ambiguous number {tok}")


def strict_loads(data: bytes):
    """Parse untrusted JSON. Rejects duplicate keys, floats, NaN, huge integers and bad Unicode."""
    try:
        v = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates,
                       parse_float=_reject, parse_constant=_reject)
    except CanonicalError:
        raise
    except (ValueError, RecursionError) as e:
        raise CanonicalError(str(e)) from e
    _check(v)
    return v


def same(a, b) -> bool:
    """Equality of canonical bytes, so True != 1, and 1.0 is rejected instead of equal to 1."""
    return canonical(a) == canonical(b)


def digest(domain: str, v) -> str:
    return hashlib.sha256(domain.encode() + b"\0" + canonical(v)).hexdigest()


def commitment(salt: bytes, evidence_digest: str) -> str:
    return hashlib.sha256(b"CVD:commit\0" + salt + bytes.fromhex(evidence_digest)).hexdigest()
