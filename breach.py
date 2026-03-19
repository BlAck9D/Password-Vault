from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Iterable

import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
DEFAULT_TIMEOUT_S = 6.0
USER_AGENT = "sps/0.1 (+https://local)"


class BreachError(RuntimeError):
    pass


@dataclass(frozen=True)
class BreachResult:
    sha1_prefix: str
    found: bool
    count: int | None = None


def check_password_breach(
    password: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    add_padding: bool = True,
) -> BreachResult:
    """
    Check a password against the Pwned Passwords k-anonymity range API.

    Only the first 5 chars of the SHA-1 hash (uppercase hex) are sent to the API.
    """
    if not isinstance(password, str) or not password:
        raise BreachError("Password must be a non-empty string")

    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]
    counts = _fetch_range_counts(prefix, timeout_s=timeout_s, add_padding=add_padding)
    count = counts.get(suffix)
    return BreachResult(sha1_prefix=prefix, found=count is not None, count=count)


def _fetch_range_counts(
    prefix: str,
    *,
    timeout_s: float,
    add_padding: bool,
) -> dict[str, int]:
    pfx = prefix.strip().upper()
    if len(pfx) != 5 or any(c not in "0123456789ABCDEF" for c in pfx):
        raise BreachError("Invalid SHA-1 prefix")

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/plain",
    }
    if add_padding:
        headers["Add-Padding"] = "true"

    url = HIBP_RANGE_URL + pfx
    try:
        r = requests.get(url, timeout=timeout_s, headers=headers)
    except requests.RequestException as e:
        raise BreachError("Network error while contacting breach API") from e

    if r.status_code == 429:
        retry_after = r.headers.get("Retry-After")
        if isinstance(retry_after, str) and retry_after.strip():
            raise BreachError(f"Rate limited by breach API (Retry-After: {retry_after})")
        raise BreachError("Rate limited by breach API (HTTP 429)")
    if r.status_code < 200 or r.status_code >= 300:
        raise BreachError(f"Breach API returned HTTP {r.status_code}")

    return _parse_range_response(r.text.splitlines())


def _parse_range_response(lines: Iterable[str]) -> dict[str, int]:
    """
    Parse range API response lines of the form:
      <35-hex-suffix>:<count>
    """
    out: dict[str, int] = {}
    for raw in lines:
        line = raw.strip()
        if not line or ":" not in line:
            continue
        left, right = line.split(":", 1)
        suffix = left.strip().upper()
        if len(suffix) != 35 or any(c not in "0123456789ABCDEF" for c in suffix):
            continue
        try:
            count = int(right.strip())
        except ValueError:
            continue
        if count < 0:
            continue
        out[suffix] = count
    return out

