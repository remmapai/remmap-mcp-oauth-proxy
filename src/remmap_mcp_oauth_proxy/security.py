"""Core cryptographic, OAuth 2.1, SSRF, and rate-limiting primitives (pure stdlib)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

# RFC 7636 code_verifier: 43..128 unreserved chars
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
# Base64url-nopad SHA-256 digest is 43 chars (allow 43..128 for strict base64url)
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43,128}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")

_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

SECURITY_HEADERS: Dict[str, str] = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}

CONSENT_SECURITY_HEADERS: Dict[str, str] = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
}


def sha256_hex(value: str) -> str:
    """Return hex-encoded SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def token_fingerprint(token: str) -> str:
    """Return a non-reversible 12-char SHA-256 prefix safe for SIEM logs."""
    if not token:
        return "none"
    return f"sha256:{sha256_hex(token)[:12]}"


def constant_time_eq(a: str, b: str) -> bool:
    """Constant-time string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_secret(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe token."""
    return secrets.token_urlsafe(nbytes)


def b64url_encode(data: bytes) -> str:
    """Base64url encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    """Base64url decode tolerating omitted padding."""
    if not isinstance(data, str):
        raise ValueError("base64url input must be str")
    pad = (-len(data)) % 4
    return base64.urlsafe_b64decode((data + ("=" * pad)).encode("ascii"))


def compute_pkce_s256(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from code_verifier."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def validate_pkce_challenge(
    code_challenge: Optional[str],
    code_challenge_method: Optional[str],
) -> Tuple[bool, str]:
    """Validate OAuth 2.1 mandatory PKCE S256 parameters at /authorize."""
    if not code_challenge:
        return False, "Missing mandatory code_challenge (PKCE S256 required)"
    if code_challenge_method != "S256":
        return False, "code_challenge_method must be 'S256' ('plain' and omitted are rejected)"
    if not _PKCE_CHALLENGE_RE.match(code_challenge):
        return False, "Invalid code_challenge format"
    return True, ""


def verify_pkce_s256(
    code_verifier: Optional[str],
    expected_challenge: str,
    code_challenge_method: str = "S256",
) -> Tuple[bool, str]:
    """Verify PKCE S256 code_verifier against stored code_challenge in constant time."""
    if code_challenge_method != "S256":
        return False, "Only PKCE S256 is permitted"
    if not code_verifier or not _PKCE_VERIFIER_RE.match(code_verifier):
        return False, "Missing or malformed code_verifier"
    computed = compute_pkce_s256(code_verifier)
    if not hmac.compare_digest(computed.encode("ascii"), expected_challenge.encode("ascii")):
        return False, "PKCE code_verifier mismatch"
    return True, ""


def is_loopback_host(hostname: Optional[str]) -> bool:
    """Return True if hostname is strictly a loopback address or localhost."""
    if not hostname:
        return False
    h = hostname.lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_redirect_uri(uri: str) -> Tuple[bool, str]:
    """Validate OAuth 2.1 / RFC 8252 / RFC 7591 redirect_uri strictly.

    Allowed:
    - https://<valid-host>... (no wildcards, no fragments, no userinfo, no backslashes)
    - http://127.0.0.1[:port]/..., http://[::1][:port]/..., http://localhost[:port]/...
    """
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        return False, "redirect_uri must be a non-empty string <= 2048 chars"
    if _CONTROL_OR_SPACE_RE.search(uri):
        return False, "redirect_uri contains whitespace or control characters"
    if "\\" in uri or "*" in uri:
        return False, "redirect_uri must not contain wildcards or backslashes"

    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return False, f"Disallowed redirect_uri scheme '{scheme}' (must be https or loopback http)"
    if parsed.fragment:
        return False, "redirect_uri must not contain a fragment (#)"
    if parsed.username is not None or parsed.password is not None:
        return False, "redirect_uri must not contain embedded credentials"
    hostname = parsed.hostname
    if not hostname:
        return False, "redirect_uri missing hostname"
    try:
        _ = parsed.port
    except ValueError:
        return False, "redirect_uri contains invalid port"

    if scheme == "http":
        if not is_loopback_host(hostname):
            return False, "Plain HTTP redirect_uri is only allowed for loopback (127.0.0.1, [::1], localhost)"
    else:
        if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
            return False, "Invalid hostname in redirect_uri"

    return True, ""


def normalize_resource_uri(uri: str) -> str:
    """Normalize an RFC 8707 resource URI for canonical comparison."""
    parsed = urlsplit(uri.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path or ""
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    elif path == "/":
        path = ""
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def validate_resource_uri(uri: str, allow_http_loopback: bool = True) -> Tuple[bool, str, str]:
    """Validate an RFC 8707 resource indicator URI. Returns (ok, reason, normalized_uri)."""
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        return False, "resource must be a non-empty URI <= 2048 chars", ""
    if _CONTROL_OR_SPACE_RE.search(uri) or "\\" in uri:
        return False, "resource URI contains disallowed characters", ""
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return False, "resource URI must use https (or loopback http)", ""
    if parsed.fragment:
        return False, "RFC 8707 resource URI must not contain a fragment", ""
    if parsed.username is not None or parsed.password is not None:
        return False, "resource URI must not contain credentials", ""
    if not parsed.hostname:
        return False, "resource URI missing hostname", ""
    try:
        _ = parsed.port
    except ValueError:
        return False, "resource URI has invalid port", ""
    if scheme == "http" and not (allow_http_loopback and is_loopback_host(parsed.hostname)):
        return False, "Non-loopback HTTP resource URI is disallowed; use HTTPS", ""
    return True, "", normalize_resource_uri(uri)


def _check_ip_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
    allow_private: bool,
) -> Tuple[bool, str]:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in _METADATA_IPS:
        return False, f"Blocked cloud metadata IP: {ip}"
    if ip.is_unspecified or ip.is_multicast:
        return False, f"Blocked unspecified/multicast IP: {ip}"
    if ip.is_link_local:
        return False, f"Blocked link-local IP: {ip}"
    if ip.is_loopback:
        if not allow_loopback:
            return False, f"Blocked loopback IP: {ip}"
        return True, ""
    if ip.is_private or ip.is_reserved:
        if not allow_private:
            return False, f"Blocked private/reserved IP: {ip}"
        return True, ""
    return True, ""


def validate_url_ssrf(
    url: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
    allow_http: bool = False,
    resolve_dns: bool = True,
) -> Tuple[bool, str, List[str]]:
    """Validate an outbound URL against SSRF, metadata IPs, and DNS rebinding traps.

    Returns (ok, reason, resolved_ips).
    """
    if not isinstance(url, str) or not url or len(url) > 2048:
        return False, "URL must be a non-empty string <= 2048 chars", []
    if _CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        return False, "URL contains disallowed control characters or backslashes", []

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return False, f"Disallowed URL scheme: {scheme}", []
    if parsed.username is not None or parsed.password is not None:
        return False, "URL must not contain embedded credentials", []
    hostname = parsed.hostname
    if not hostname:
        return False, "URL missing hostname", []
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return False, "URL has invalid port", []

    if scheme == "http" and not allow_http and not (allow_loopback and is_loopback_host(hostname)):
        return False, "Plain HTTP URL disallowed (use HTTPS)", []

    # Check if IP literal first
    resolved: List[str] = []
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
        ok, reason = _check_ip_allowed(ip, allow_loopback=allow_loopback, allow_private=allow_private)
        if not ok:
            return False, reason, []
        return True, "", [str(ip)]
    except ValueError:
        pass

    if not resolve_dns:
        return True, "", []

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed for '{hostname}': {exc}", []

    seen = set()
    for info in infos:
        addr = info[4][0]
        if addr in seen:
            continue
        seen.add(addr)
        try:
            ip = ipaddress.ip_address(addr.split("%")[0])
        except ValueError:
            return False, f"Unparseable resolved IP: {addr}", []
        ok, reason = _check_ip_allowed(ip, allow_loopback=allow_loopback, allow_private=allow_private)
        if not ok:
            return False, reason, []
        resolved.append(str(ip))

    if not resolved:
        return False, f"No IP addresses resolved for '{hostname}'", []
    return True, "", resolved


def _escape_auth_param(value: str) -> str:
    clean = value.replace("\r", " ").replace("\n", " ").replace("\\", "\\\\").replace('"', '\\"')
    return clean


def build_www_authenticate(
    resource_metadata_url: str,
    *,
    error: Optional[str] = None,
    error_description: Optional[str] = None,
    scope: Optional[str] = None,
) -> str:
    """Build RFC 9728 / RFC 6750 compliant WWW-Authenticate Bearer header."""
    parts = [f'resource_metadata="{_escape_auth_param(resource_metadata_url)}"']
    if error:
        parts.append(f'error="{_escape_auth_param(error)}"')
    if error_description:
        parts.append(f'error_description="{_escape_auth_param(error_description)}"')
    if scope:
        parts.append(f'scope="{_escape_auth_param(scope)}"')
    return "Bearer " + ", ".join(parts)


class TokenBucketLimiter:
    """Thread-safe per-key token-bucket rate limiter with bounded memory."""

    def __init__(self, rate_per_minute: float, burst: int, max_keys: int = 10000) -> None:
        self.rate_per_sec = max(rate_per_minute, 0.1) / 60.0
        self.burst = max(int(burst), 1)
        self.max_keys = max(int(max_keys), 100)
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, int]:
        """Consume cost tokens. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) >= self.max_keys and key not in self._buckets:
                oldest = sorted(self._buckets.items(), key=lambda kv: kv[1][1])
                evict_n = max(1, len(oldest) // 10)
                for k, _ in oldest[:evict_n]:
                    self._buckets.pop(k, None)

            tokens, last = self._buckets.get(key, (float(self.burst), now))
            elapsed = max(0.0, now - last)
            tokens = min(float(self.burst), tokens + elapsed * self.rate_per_sec)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True, 0
            self._buckets[key] = (tokens, now)
            needed = cost - tokens
            retry_after = max(1, int(needed / self.rate_per_sec) + 1)
            return False, retry_after
