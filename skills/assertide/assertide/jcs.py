"""RFC 8785 canonical JSON and evidence/1 identity."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any


class JCSError(ValueError):
    pass


SHA256_PATTERN = r"sha256:[0-9a-f]{64}"
MAX_SAFE_INT = (1 << 53) - 1
_EXACT_INT_LIMIT = 2**53


def _check_unicode(value: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise JCSError("JSON strings cannot contain lone surrogates") from exc


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        _check_unicode(key)
        if key in result:
            raise JCSError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _nonfinite(token: str) -> Any:
    raise JCSError(f"non-finite JSON number: {token}")


def _binary64(value: int | float | str) -> float:
    try:
        number = float(value)
    except OverflowError as exc:
        raise JCSError("JSON number exceeds binary64 range") from exc
    if not math.isfinite(number):
        raise JCSError("JSON number must be finite in binary64")
    return number


def _check_decoded(value: Any) -> None:
    if isinstance(value, str):
        _check_unicode(value)
    elif isinstance(value, dict):
        for item in value.values():
            _check_decoded(item)
    elif isinstance(value, list):
        for item in value:
            _check_decoded(item)
    elif type(value) is int and abs(value) > _EXACT_INT_LIMIT:
        _binary64(value)


def load_strict_json(raw: bytes | str) -> Any:
    """Parse UTF-8 JSON, rejecting duplicates, bad Unicode and non-finite numbers."""
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="strict")
        elif not isinstance(raw, str):
            raise JCSError("expected JSON bytes or text")
        _check_unicode(raw)
        result = json.loads(raw, object_pairs_hook=_object, parse_constant=_nonfinite,
                            parse_float=_binary64)
        _check_decoded(result)
        return result
    except JCSError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JCSError(f"invalid JSON: {exc}") from exc


def format_es_number(value: int | float) -> str:
    if type(value) is int and abs(value) <= _EXACT_INT_LIMIT:
        return str(value)
    if type(value) not in (int, float):
        raise JCSError("expected an int or float")
    number = _binary64(value)
    if number == 0:
        return "0"
    # Python's shortest round-tripping binary64 digits use the same nearest/even
    # tie break; ECMAScript differs in how it positions the decimal point.
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = whole + fraction
    significant = digits.lstrip("0")
    n = len(whole) + int(exponent or "0") - (len(digits) - len(significant))
    digits = significant.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        text = f"{mantissa}e{n - 1:+d}"
    return "-" + text if number < 0 else text


def format_es_string(value: str) -> str:
    _check_unicode(value)
    return json.dumps(value, ensure_ascii=False)


def _utf16_key(key: str) -> bytes:
    if not isinstance(key, str):
        raise JCSError("JSON object keys must be strings")
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise JCSError("JSON object keys cannot contain lone surrogates") from exc


def _dump(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return format_es_string(value)
    if type(value) in (int, float):
        return format_es_number(value)
    if isinstance(value, list):
        return "[" + ",".join(map(_dump, value)) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(
            format_es_string(key) + ":" + _dump(value[key])
            for key in sorted(value, key=_utf16_key)
        ) + "}"
    raise JCSError(f"not a JSON value: {type(value).__name__}")


def jcs_dumps(value: Any) -> str:
    try:
        return _dump(value)
    except RecursionError as exc:
        raise JCSError("JSON value is too deeply nested or circular") from exc


def jcs_bytes(value: Any) -> bytes:
    return jcs_dumps(value).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def evidence_id(body: dict[str, Any]) -> str:
    return sha256_bytes(b"evidence/1\x00" + jcs_bytes(body))


def signing_payload(receipt_id: str) -> bytes:
    if not isinstance(receipt_id, str) or not re.fullmatch(SHA256_PATTERN, receipt_id):
        raise JCSError("invalid evidence receipt ID")
    return f"evidence/1:{receipt_id}".encode("ascii")
