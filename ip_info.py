from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from typing import Any

import requests


DEFAULT_TIMEOUT_S = 6.0
USER_AGENT = "sps/0.1 (+https://local)"


@dataclass(frozen=True)
class PublicIPInfo:
    ip: str
    country: str | None = None
    region: str | None = None
    city: str | None = None
    postal: str | None = None
    timezone: str | None = None
    isp: str | None = None
    org: str | None = None
    asn: str | None = None


@dataclass(frozen=True)
class PublicIPReport:
    info: PublicIPInfo
    enrich_attempted: bool
    provider_successes: list[str] = field(default_factory=list)
    provider_failures: dict[str, str] = field(default_factory=dict)


class IPInfoError(RuntimeError):
    pass


def _get_json(url: str, *, timeout_s: float) -> dict[str, Any]:
    try:
        r = requests.get(
            url,
            timeout=timeout_s,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
    except requests.RequestException as e:
        raise IPInfoError(str(e)) from e

    if r.status_code < 200 or r.status_code >= 300:
        raise IPInfoError(f"HTTP {r.status_code} from {url}")

    try:
        data = r.json()
    except ValueError as e:  # invalid JSON
        raise IPInfoError(f"Invalid JSON from {url}") from e

    if not isinstance(data, dict):
        raise IPInfoError(f"Unexpected JSON shape from {url}")
    return data


def _is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def fetch_public_ip(*, timeout_s: float = DEFAULT_TIMEOUT_S) -> str:
    """
    Fetch public IP (best-effort).
    Primary: ipify JSON.
    Fallback: api64.ipify.org (same provider, different host).
    """
    last_err: str | None = None
    for url in (
        "https://api.ipify.org?format=json",
        "https://api64.ipify.org?format=json",
    ):
        try:
            data = _get_json(url, timeout_s=timeout_s)
            ip = data.get("ip")
            if isinstance(ip, str):
                ip = ip.strip()
                if ip and _is_valid_ip(ip):
                    return ip
                last_err = f"Invalid 'ip' value from {url}"
            else:
                last_err = f"Missing 'ip' in response from {url}"
        except IPInfoError as e:
            last_err = str(e)
            continue

    raise IPInfoError(last_err or "Failed to fetch public IP")


def enrich_ip(
    ip: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> tuple[PublicIPInfo, list[str], dict[str, str]]:
    """
    Best-effort enrichment using multiple free providers.

    Returns:
    - PublicIPInfo (base info if enrichment fails)
    - provider_successes (provider name strings)
    - provider_failures (provider name -> short error)
    """
    base = PublicIPInfo(ip=ip)
    provider_successes: list[str] = []
    provider_failures: dict[str, str] = {}
    # Provider 1: ip-api.com (free tier commonly HTTP-only; may be blocked)
    # Note: "as" field is typically like "AS15169 Google LLC".
    url_ip_api = (
        "http://ip-api.com/json/"
        + ip
        + "?fields=status,message,country,regionName,city,zip,timezone,isp,org,as"
    )
    try:
        data = _get_json(url_ip_api, timeout_s=timeout_s)
        if data.get("status") == "success":
            as_field = data.get("as")
            asn = as_field if isinstance(as_field, str) and as_field.strip() else None
            provider_successes.append("ip-api.com")
            return (
                PublicIPInfo(
                    ip=ip,
                    country=_opt_str(data.get("country")),
                    region=_opt_str(data.get("regionName")),
                    city=_opt_str(data.get("city")),
                    postal=_opt_str(data.get("zip")),
                    timezone=_opt_str(data.get("timezone")),
                    isp=_opt_str(data.get("isp")),
                    org=_opt_str(data.get("org")),
                    asn=asn,
                ),
                provider_successes,
                provider_failures,
            )
        # If provider returns JSON but not success, treat it as a failure reason.
        provider_failures["ip-api.com"] = str(
            data.get("message") or "ip-api status != success"
        )
    except IPInfoError as e:
        provider_failures["ip-api.com"] = str(e)

    # Provider 2: ipwho.is (HTTPS, no key; shape differs)
    # Docs-like fields: success, country, region, city, postal, timezone.id, connection.isp/org/asn
    url_ipwho = "https://ipwho.is/" + ip
    try:
        data = _get_json(url_ipwho, timeout_s=timeout_s)
        if data.get("success") is True:
            timezone = None
            tz = data.get("timezone")
            if isinstance(tz, dict):
                timezone = _opt_str(tz.get("id"))

            conn = data.get("connection")
            isp = org = asn = None
            if isinstance(conn, dict):
                isp = _opt_str(conn.get("isp"))
                org = _opt_str(conn.get("org"))
                asn = _opt_str(conn.get("asn"))

            provider_successes.append("ipwho.is")
            return (
                PublicIPInfo(
                    ip=ip,
                    country=_opt_str(data.get("country")),
                    region=_opt_str(data.get("region")),
                    city=_opt_str(data.get("city")),
                    postal=_opt_str(data.get("postal")),
                    timezone=timezone,
                    isp=isp,
                    org=org,
                    asn=asn,
                ),
                provider_successes,
                provider_failures,
            )
        provider_failures["ipwho.is"] = str(
            data.get("message") or "ipwho success != true"
        )
    except IPInfoError as e:
        provider_failures["ipwho.is"] = str(e)

    return base, provider_successes, provider_failures


def get_public_ip_info(
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    enrich: bool = False,
) -> PublicIPReport:
    ip = fetch_public_ip(timeout_s=timeout_s)
    if not enrich:
        return PublicIPReport(info=PublicIPInfo(ip=ip), enrich_attempted=False)

    enriched, successes, failures = enrich_ip(ip, timeout_s=timeout_s)
    return PublicIPReport(
        info=enriched,
        enrich_attempted=True,
        provider_successes=successes,
        provider_failures=failures,
    )


def _opt_str(v: Any) -> str | None:
    if isinstance(v, str):
        s = v.strip()
        return s or None
    return None

