"""Core cryptographic, OAuth 2.1, pinned-IP SSRF, Origin, URI canonicalization, and rate-limiting primitives (pure stdlib)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import math
import posixpath
import re
import secrets
import socket
import ssl
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

# RFC 7636 code_verifier: 43..128 unreserved chars
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
# Base64url-nopad SHA-256 digest is 43 chars (allow 43..128 for strict base64url)
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43,128}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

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


def has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII control characters (0x00-0x1f, 0x7f)."""
    return bool(_CONTROL_CHARS_RE.search(value))


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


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


def canonicalize_mcp_resource_uri(uri: str) -> Tuple[bool, str, str]:
    r"""Canonicalize an MCP resource URI (e.g. file:///..., https://..., s3://...) to defeat traversal bypasses.

    Defends against:
    - Dot-segment traversal (file:///public/../secrets/key -> file:///secrets/key)
    - Single & double percent-encoding (%2e%2e, %252e%252e, %2f, %5c)
    - Backslash separators (file:///secrets\key -> file:///secrets/key)
    - Mixed-case scheme or hostname (FILE:///secrets/ -> file:///secrets/)
    - Null bytes and ASCII control characters
    """
    if not isinstance(uri, str) or not uri or len(uri) > 4096:
        return False, "Resource URI must be a non-empty string <= 4096 chars", ""
    if has_control_chars(uri):
        return False, "Resource URI contains disallowed control characters", ""

    # Decode up to 2 rounds to catch double-encoded traversal (%252e%252e, %252f, %2500)
    decoded = uri.strip()
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if has_control_chars(decoded):
        return False, "Decoded resource URI contains disallowed control characters", ""

    normalized_slashes = decoded.replace("\\", "/")
    parsed = urlsplit(normalized_slashes)
    scheme = parsed.scheme.lower()
    if not scheme:
        return False, "Resource URI missing scheme", ""

    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return False, "Resource URI contains invalid port", ""
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = f"{host}:{port}" if port is not None else host

    raw_path = parsed.path or ""
    had_trailing_slash = raw_path.endswith("/") and len(raw_path) > 1
    if raw_path:
        norm_path = posixpath.normpath(raw_path)
        # posixpath.normpath("//foo") returns "//foo" per POSIX; collapse leading slashes
        while norm_path.startswith("//"):
            norm_path = norm_path[1:]
        if not norm_path.startswith("/") and raw_path.startswith("/"):
            norm_path = "/" + norm_path
        if had_trailing_slash and not norm_path.endswith("/"):
            norm_path += "/"
    else:
        norm_path = ""

    # Preserve file:/// triple-slash authority form
    if scheme == "file" and not netloc:
        canon = f"file://{norm_path}"
        if parsed.query:
            canon = f"{canon}?{parsed.query}"
        return True, "", canon

    canon = urlunsplit((scheme, netloc, norm_path, parsed.query, ""))
    return True, "", canon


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


def normalize_origin(url_or_origin: str) -> Optional[str]:
    """Extract canonical 'scheme://host[:port]' origin from a URL or Origin header value."""
    if not isinstance(url_or_origin, str):
        return None
    s = url_or_origin.strip()
    if not s or _CONTROL_OR_SPACE_RE.search(s):
        return None
    if s.lower() == "null":
        return "null"
    parsed = urlsplit(s)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    return f"{scheme}://{host}:{port}" if port is not None else f"{scheme}://{host}"


def validate_origin_header(
    origin_header: Optional[str],
    *,
    allowed_origins: List[str],
    public_url: str,
) -> Tuple[bool, str]:
    """Validate HTTP Origin header per MCP spec to prevent DNS-rebinding & cross-origin attacks.

    If Origin header is absent (non-browser CLI/agent clients), returns (True, "").
    If Origin header is present, it MUST match either:
    - an entry in allowed_origins (exact canonical origin),
    - the canonical origin of public_url, or
    - a loopback origin when public_url itself is loopback and allowed_origins is empty.
    """
    if origin_header is None or origin_header == "":
        return True, ""

    norm = normalize_origin(origin_header)
    if norm is None:
        return False, "Malformed Origin header"

    allowed_norm = set()
    for a in allowed_origins:
        if a.strip() == "*":
            return True, ""
        na = normalize_origin(a)
        if na:
            allowed_norm.add(na)

    if norm == "null":
        if "null" in allowed_norm:
            return True, ""
        return False, "Origin 'null' is rejected (DNS-rebinding/sandbox protection)"

    pub_norm = normalize_origin(public_url)
    if pub_norm:
        allowed_norm.add(pub_norm)

    if norm in allowed_norm:
        return True, ""

    # If public_url is loopback and no explicit allowlist was set, permit loopback origins
    pub_parsed = urlsplit(public_url)
    if not allowed_origins and is_loopback_host(pub_parsed.hostname):
        orig_parsed = urlsplit(norm)
        if is_loopback_host(orig_parsed.hostname):
            return True, ""

    return False, f"Origin '{norm}' is not in allowed_origins"


def _check_ip_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
    allow_private: bool,
) -> Tuple[bool, str]:
    # Unwrap IPv6 transition mechanisms to inspect embedded IPv4
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ok_v4, reason_v4 = _check_ip_allowed(ip.sixtofour, allow_loopback=allow_loopback, allow_private=allow_private)
            if not ok_v4:
                return False, f"Blocked 6to4 IP ({reason_v4})"
        elif ip.teredo:
            for embedded in ip.teredo:
                ok_v4, reason_v4 = _check_ip_allowed(embedded, allow_loopback=allow_loopback, allow_private=allow_private)
                if not ok_v4:
                    return False, f"Blocked Teredo IP ({reason_v4})"
        elif ip in _NAT64_NET:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            ok_v4, reason_v4 = _check_ip_allowed(embedded_v4, allow_loopback=allow_loopback, allow_private=allow_private)
            if not ok_v4:
                return False, f"Blocked NAT64 IP ({reason_v4})"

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
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET:
            if not allow_private:
                return False, f"Blocked CGNAT shared-space IP: {ip}"
            return True, ""
        if ip in _BENCHMARK_NET:
            if not allow_private:
                return False, f"Blocked benchmarking IP: {ip}"
            return True, ""
    if ip.is_private or ip.is_reserved or not ip.is_global:
        if not allow_private:
            return False, f"Blocked private/non-global IP: {ip}"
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
    """Validate an outbound URL against SSRF, metadata IPs, CGNAT, IPv6-mapped IPs, and DNS rebinding.

    Returns (ok, reason, resolved_ips). Callers SHOULD connect directly to resolved_ips[0]
    via PinnedHTTPConnection / PinnedHTTPSConnection to eliminate DNS TOCTOU races.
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


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP (prevents DNS-rebinding TOCTOU)."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float = 10.0,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated IP while preserving TLS SNI & cert verification."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float = 10.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def create_pinned_connection(
    scheme: str,
    host: str,
    port: int,
    *,
    pinned_ip: str,
    timeout: float = 10.0,
) -> http.client.HTTPConnection:
    """Create a pinned-IP HTTP or HTTPS connection."""
    if scheme.lower() == "https":
        return PinnedHTTPSConnection(
            host,
            port,
            pinned_ip=pinned_ip,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    return PinnedHTTPConnection(host, port, pinned_ip=pinned_ip, timeout=timeout)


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
