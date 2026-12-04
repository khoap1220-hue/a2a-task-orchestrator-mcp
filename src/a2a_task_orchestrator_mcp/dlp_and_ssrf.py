"""Tenant Isolation (`SPEC_CLASS_13`), DLP Artifact Scrubbing (`SPEC_CLASS_14`), and SSRF Endpoint Guard."""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from typing import Any

TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@\-]{1,127}$")
FORBIDDEN_TENANT_TOKENS: frozenset[str] = frozenset(
    {"*", "%", "?", "all", "any", "wildcard", "global", "default_wildcard", "none", "null"}
)

INTERNAL_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)
INTERNAL_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".corp",
    ".lan",
)

IPV4_LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")
IPV4_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
IPV4_IMDS_LINK_LOCAL_NET = ipaddress.ip_network("169.254.0.0/16")
IPV4_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
IPV4_THIS_NET = ipaddress.ip_network("0.0.0.0/8")

IPV6_LOOPBACK_NET = ipaddress.ip_network("::1/128")
IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")
IPV6_LINK_LOCAL_NET = ipaddress.ip_network("fe80::/10")

# DLP patterns (`SPEC_CLASS_14`)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}={0,2}")
_API_KEY_RE = re.compile(
    r"(?:"
    r"sk-ant-[A-Za-z0-9_\-]{16,}"
    r"|sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}"
    r"|rk_(?:live|test)_[A-Za-z0-9_\-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{30,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{16,}"
    r"|(?:croo_sk|ugig_live|owk|dwk|af)_[A-Za-z0-9_\-]{8,}"
    r"|0x[0-9a-fA-F]{64}"
    r")"
)
_CVV_TEXT_RE = re.compile(r"(?i)(\b(?:cvv|cvc|cvv2|security_code)\b\s*[:=]\s*[\"']?)\d{3,4}([\"']?)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "secret_key",
        "webhook_secret",
        "hmac_secret",
        "card_number",
        "pan",
        "cvv",
        "cvc",
    }
)


class TenantIsolationError(ValueError):
    """Raised when `tenant_id` violates `SPEC_CLASS_13` multi-tenant isolation invariants."""


class SSRFBlockedError(ValueError):
    """Raised when an endpoint URL violates SSRF or transport security guards."""


def validate_tenant_id(tenant_id: Any) -> str:
    """Enforce `SPEC_CLASS_13` strict non-empty, non-wildcard `tenant_id` validation."""
    if not isinstance(tenant_id, str):
        raise TenantIsolationError("SPEC_CLASS_13: `tenant_id` must be a non-empty string.")
    cleaned = tenant_id.strip()
    if not cleaned:
        raise TenantIsolationError("SPEC_CLASS_13: `tenant_id` cannot be empty or whitespace.")
    if cleaned.lower() in FORBIDDEN_TENANT_TOKENS or "*" in cleaned or "%" in cleaned or "?" in cleaned:
        raise TenantIsolationError(f"SPEC_CLASS_13: Wildcard or global `tenant_id` ({cleaned!r}) is forbidden.")
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise TenantIsolationError("SPEC_CLASS_13: Path traversal or separator characters are forbidden in `tenant_id`.")
    if not TENANT_ID_RE.match(cleaned):
        raise TenantIsolationError(
            "SPEC_CLASS_13: `tenant_id` must be 2..128 chars matching `^[A-Za-z0-9][A-Za-z0-9._:@\\-]{1,127}$`."
        )
    return cleaned


def _passes_luhn(digits: str) -> bool:
    """Verify ISO/IEC 7812 Luhn check digit for 13..19 digit payment card candidates."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _scrub_string(raw: str, categories: set[str]) -> str:
    out = raw
    if _PRIVATE_KEY_RE.search(out):
        out = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", out)
        categories.add("PRIVATE_KEY")
    if _BEARER_RE.search(out):
        out = _BEARER_RE.sub("Bearer [REDACTED_BEARER_TOKEN]", out)
        categories.add("BEARER_TOKEN")
    if _API_KEY_RE.search(out):
        out = _API_KEY_RE.sub("[REDACTED_API_KEY]", out)
        categories.add("API_KEY")
    if _CVV_TEXT_RE.search(out):
        out = _CVV_TEXT_RE.sub(r"\1[REDACTED_CVV]\2", out)
        categories.add("CVV")

    def _replace_card(match: re.Match[str]) -> str:
        candidate = match.group(0)
        digits = candidate.replace(" ", "").replace("-", "")
        if _passes_luhn(digits):
            categories.add("PAYMENT_CARD")
            return "[REDACTED_PAYMENT_CARD]"
        return candidate

    out = _CARD_CANDIDATE_RE.sub(_replace_card, out)
    return out


def scrub_artifact_dlp(value: Any) -> tuple[Any, list[str]]:
    """Recursively scrub raw secrets, tokens, keys, and payment cards (`SPEC_CLASS_14`)."""
    categories: set[str] = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scrub_string(node, categories)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            cleaned_dict: dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                key_norm = key_str.strip().lower().replace("-", "_")
                if key_norm in _SENSITIVE_FIELD_NAMES and isinstance(v, str) and v.strip():
                    if not v.strip().startswith("[REDACTED_"):
                        if key_norm in {"cvv", "cvc"}:
                            categories.add("CVV")
                            cleaned_dict[key_str] = "[REDACTED_CVV]"
                        elif key_norm in {"card_number", "pan"}:
                            categories.add("PAYMENT_CARD")
                            cleaned_dict[key_str] = "[REDACTED_PAYMENT_CARD]"
                        elif key_norm == "authorization":
                            categories.add("BEARER_TOKEN")
                            cleaned_dict[key_str] = "[REDACTED_BEARER_TOKEN]"
                        else:
                            categories.add("API_KEY")
                            cleaned_dict[key_str] = "[REDACTED_API_KEY]"
                    else:
                        cleaned_dict[key_str] = v
                else:
                    cleaned_dict[key_str] = _walk(v)
            return cleaned_dict
        return node

    scrubbed = _walk(value)
    return scrubbed, sorted(categories)


def _classify_ip_ssrf(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[str, str] | None:
    """Return `(violation_code, detail)` if `ip_obj` falls in any forbidden SSRF range."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _classify_ip_ssrf(ip_obj.ipv4_mapped)

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in IPV4_LOOPBACK_NET:
            return ("SSRF_LOOPBACK_BLOCKED", f"IPv4 loopback address {ip_obj} (127.0.0.0/8) is forbidden.")
        if ip_obj in IPV4_IMDS_LINK_LOCAL_NET:
            return (
                "SSRF_LINK_LOCAL_IMDS_BLOCKED",
                f"Cloud IMDS / link-local IPv4 address {ip_obj} (169.254.0.0/16) is forbidden.",
            )
        for net in IPV4_RFC1918_NETS:
            if ip_obj in net:
                return ("SSRF_RFC1918_PRIVATE_BLOCKED", f"Private RFC 1918 IPv4 address {ip_obj} ({net}) is forbidden.")
        if ip_obj in IPV4_CGNAT_NET:
            return ("SSRF_CGNAT_BLOCKED", f"Carrier-grade NAT IPv4 address {ip_obj} (100.64.0.0/10) is forbidden.")
        if (
            ip_obj in IPV4_THIS_NET
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return ("SSRF_RESERVED_IP_BLOCKED", f"Non-public IPv4 address {ip_obj} is forbidden.")
        return None

    # IPv6 checks
    if ip_obj in IPV6_LOOPBACK_NET or ip_obj.is_loopback:
        return ("SSRF_LOOPBACK_BLOCKED", f"IPv6 loopback address {ip_obj} (::1/128) is forbidden.")
    if ip_obj in IPV6_ULA_NET:
        return ("SSRF_IPV6_ULA_BLOCKED", f"IPv6 Unique Local Address {ip_obj} (fc00::/7) is forbidden.")
    if ip_obj in IPV6_LINK_LOCAL_NET or ip_obj.is_link_local:
        return ("SSRF_LINK_LOCAL_IMDS_BLOCKED", f"IPv6 link-local address {ip_obj} (fe80::/10) is forbidden.")
    if ip_obj.is_private or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return ("SSRF_RESERVED_IP_BLOCKED", f"Non-public IPv6 address {ip_obj} is forbidden.")
    return None


def _try_parse_ip_or_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 literals as well as hex/octal/integer IPv4 SSRF bypass encodings."""
    clean_host = host.strip("[]")
    if "%" in clean_host:
        clean_host = clean_host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean_host)
    except ValueError:
        pass

    # Detect integer/hex/octal IPv4 encodings (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9.]+)", clean_host):
        try:
            packed = socket.inet_aton(clean_host)
            return ipaddress.IPv4Address(packed)
        except OSError:
            return None
    return None


def audit_https_endpoint_ssrf(url: str, *, resolve_dns: bool = False) -> dict[str, Any]:
    """Audit an HTTPS webhook or AgentCard URL against SSRF, scheme, and credential-leak vectors."""
    raw_url = (url or "").strip()
    violations: list[dict[str, str]] = []

    if not raw_url:
        return {
            "safe": False,
            "scheme": "",
            "hostname": "",
            "sanitized_url": "",
            "violations": [{"code": "EMPTY_URL", "detail": "Endpoint URL cannot be empty."}],
        }

    parsed = urllib.parse.urlsplit(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        violations.append(
            {
                "code": "NON_HTTPS_SCHEME",
                "detail": f"Scheme {scheme!r} is forbidden; only `https://` endpoints are permitted.",
            }
        )

    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        violations.append(
            {
                "code": "EMBEDDED_URL_CREDENTIALS",
                "detail": "Embedded userinfo credentials (`user:pass@host`) in endpoint URLs are forbidden.",
            }
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        violations.append({"code": "MISSING_HOSTNAME", "detail": "URL is missing a valid hostname."})
    else:
        if hostname in INTERNAL_HOSTNAMES or any(hostname.endswith(sfx) for sfx in INTERNAL_HOST_SUFFIXES):
            violations.append(
                {
                    "code": "INTERNAL_HOSTNAME_BLOCKED",
                    "detail": f"Internal/local hostname {hostname!r} is forbidden.",
                }
            )

        literal_ip = _try_parse_ip_or_obfuscated_ipv4(hostname)
        if literal_ip is not None:
            ip_violation = _classify_ip_ssrf(literal_ip)
            if ip_violation is not None:
                violations.append({"code": ip_violation[0], "detail": ip_violation[1]})
        elif resolve_dns and not violations:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
                seen_ips: set[str] = set()
                for info in infos:
                    ip_str = str(info[4][0]).split("%", 1)[0]
                    if ip_str in seen_ips:
                        continue
                    seen_ips.add(ip_str)
                    resolved_ip = ipaddress.ip_address(ip_str)
                    ip_violation = _classify_ip_ssrf(resolved_ip)
                    if ip_violation is not None:
                        violations.append(
                            {
                                "code": ip_violation[0],
                                "detail": f"DNS resolution for {hostname!r} resolved to blocked IP: {ip_violation[1]}",
                            }
                        )
            except OSError as exc:
                violations.append(
                    {
                        "code": "DNS_RESOLUTION_FAILED",
                        "detail": f"Unable to resolve hostname {hostname!r}: {exc}",
                    }
                )

    # Strip any embedded userinfo from sanitized_url representation
    clean_netloc = hostname
    if parsed.port:
        clean_netloc = f"{hostname}:{parsed.port}"
    sanitized_url = urllib.parse.urlunsplit((scheme, clean_netloc, parsed.path, parsed.query, ""))

    return {
        "safe": len(violations) == 0,
        "scheme": scheme,
        "hostname": hostname,
        "sanitized_url": sanitized_url,
        "violations": violations,
    }
