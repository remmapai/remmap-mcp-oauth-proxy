"""External IdP token verifier: RFC 7662 introspection (TTL cache + SSRF guard) and JWT verification (pure stdlib)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from .config import ExternalIdPConfig
from .security import (
    b64url_decode,
    constant_time_eq,
    normalize_resource_uri,
    sha256_hex,
    token_fingerprint,
    validate_url_ssrf,
)

# ASN.1 DigestInfo prefixes for RSASSA-PKCS1-v1_5 (RFC 8017 Section 9.2)
_RSA_DIGEST_INFO = {
    "RS256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "RS384": (hashlib.sha384, bytes.fromhex("3041300d060960864801650304020205000430")),
    "RS512": (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440")),
}

_HMAC_HASHES = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


@dataclass
class VerifiedToken:
    subject: str
    client_id: str
    scopes: List[str]
    resource: str
    token_id: str
    exp: float


def _verify_rsa_pkcs1v15(alg: str, signing_input: bytes, signature: bytes, n_b64: str, e_b64: str) -> bool:
    """Pure-stdlib RSASSA-PKCS1-v1_5 signature verification using JWK (n, e)."""
    if alg not in _RSA_DIGEST_INFO:
        return False
    hash_fn, prefix = _RSA_DIGEST_INFO[alg]
    try:
        n_bytes = b64url_decode(n_b64)
        e_bytes = b64url_decode(e_b64)
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        k = (n.bit_length() + 7) // 8
        if len(signature) != k or k < 128 or e < 3 or e % 2 == 0:
            return False
        sig_int = int.from_bytes(signature, "big")
        if sig_int >= n:
            return False
        em_int = pow(sig_int, e, n)
        em = em_int.to_bytes(k, "big")
    except Exception:
        return False

    digest = hash_fn(signing_input).digest()
    t = prefix + digest
    ps_len = k - len(t) - 3
    if ps_len < 8:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def _extract_scopes(claims: Dict[str, Any]) -> List[str]:
    scope = claims.get("scope")
    if isinstance(scope, str):
        return [s for s in scope.split() if s]
    scp = claims.get("scp")
    if isinstance(scp, list):
        return [str(s) for s in scp if isinstance(s, str) and s]
    if isinstance(scp, str):
        return [s for s in scp.split() if s]
    return []


def _audience_matches(aud: Any, expected_resource: str) -> bool:
    norm_expected = normalize_resource_uri(expected_resource)
    candidates: List[str] = []
    if isinstance(aud, str):
        candidates = [aud]
    elif isinstance(aud, list):
        candidates = [str(a) for a in aud if isinstance(a, str)]
    for c in candidates:
        if constant_time_eq(c, expected_resource):
            return True
        if c.startswith(("http://", "https://")):
            if constant_time_eq(normalize_resource_uri(c), norm_expected):
                return True
    return False


def _ssrf_safe_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 5.0,
    allow_private: bool = False,
) -> Tuple[int, bytes]:
    """Perform a single SSRF-guarded HTTP/HTTPS request without following redirects."""
    ok, reason, _ = validate_url_ssrf(
        url,
        allow_loopback=allow_private,
        allow_private=allow_private,
        allow_http=allow_private,
        resolve_dns=True,
    )
    if not ok:
        raise ValueError(f"SSRF guard blocked outbound IdP request: {reason}")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        req_headers = {"User-Agent": "remmap-mcp-oauth-proxy/0.1.0", "Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        # Do NOT follow redirects (prevents redirect-to-metadata SSRF)
        data = resp.read(524_288)
        return resp.status, data
    finally:
        conn.close()


class ExternalTokenVerifier:
    """Verifies Bearer tokens against an external IdP via JWT/JWKS or RFC 7662 introspection."""

    def __init__(self, cfg: ExternalIdPConfig, expected_resource: str) -> None:
        self.cfg = cfg
        self.expected_resource = normalize_resource_uri(expected_resource)
        self._lock = threading.Lock()
        # sha256(token) -> (VerifiedToken | None, cache_expiry_epoch)
        self._introspection_cache: Dict[str, Tuple[Optional[VerifiedToken], float]] = {}
        self._jwks_cache: Optional[Tuple[Dict[str, Any], float]] = None

    def verify(self, token: str) -> Tuple[Optional[VerifiedToken], str]:
        if not token:
            return None, "missing_token"

        # 1. Try local JWT verification if token looks like a 3-part JWT and JWT verification is configured
        if token.count(".") == 2 and (
            self.cfg.jwt_hs256_secret or self.cfg.jwt_jwks or self.cfg.jwt_jwks_url
        ):
            vt, reason = self.verify_jwt(token)
            if vt is not None:
                return vt, "ok"
            # If introspection is NOT configured, return the JWT failure directly
            if not self.cfg.introspection_url:
                return None, reason

        # 2. Try RFC 7662 introspection
        if self.cfg.introspection_url:
            return self.verify_introspection(token)

        return None, "invalid_token"

    def _get_jwks(self) -> Optional[Dict[str, Any]]:
        if self.cfg.jwt_jwks is not None:
            return self.cfg.jwt_jwks
        if not self.cfg.jwt_jwks_url:
            return None
        now = time.time()
        with self._lock:
            if self._jwks_cache and self._jwks_cache[1] > now:
                return self._jwks_cache[0]
        try:
            status, data = _ssrf_safe_http_request(
                self.cfg.jwt_jwks_url,
                method="GET",
                timeout=5.0,
                allow_private=self.cfg.allow_private_idp,
            )
            if status != 200:
                return None
            jwks = json.loads(data.decode("utf-8"))
            if isinstance(jwks, dict) and isinstance(jwks.get("keys"), list):
                with self._lock:
                    self._jwks_cache = (jwks, now + 300.0)
                return jwks
        except Exception:
            return None
        return None

    def verify_jwt(self, token: str) -> Tuple[Optional[VerifiedToken], str]:
        parts = token.split(".")
        if len(parts) != 3:
            return None, "malformed_jwt"
        hdr_b64, pay_b64, sig_b64 = parts
        try:
            header = json.loads(b64url_decode(hdr_b64).decode("utf-8"))
            claims = json.loads(b64url_decode(pay_b64).decode("utf-8"))
            signature = b64url_decode(sig_b64)
        except Exception:
            return None, "malformed_jwt"

        if not isinstance(header, dict) or not isinstance(claims, dict):
            return None, "malformed_jwt"

        alg = header.get("alg")
        if not isinstance(alg, str) or not alg or alg.lower() == "none":
            return None, "disallowed_alg_none"

        allowed_algs = [a for a in self.cfg.jwt_allowed_algs if a.lower() != "none"]
        if alg not in allowed_algs:
            return None, f"disallowed_alg:{alg}"

        signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")

        # Strict algorithm-family separation (prevents RS256->HS256 confusion)
        if alg in _HMAC_HASHES:
            if not self.cfg.jwt_hs256_secret:
                return None, "hmac_key_not_configured"
            expected_sig = hmac.new(
                self.cfg.jwt_hs256_secret.encode("utf-8"),
                signing_input,
                _HMAC_HASHES[alg],
            ).digest()
            if not hmac.compare_digest(signature, expected_sig):
                return None, "invalid_signature"
        elif alg in _RSA_DIGEST_INFO:
            jwks = self._get_jwks()
            if not jwks or not isinstance(jwks.get("keys"), list):
                return None, "jwks_unavailable"
            kid = header.get("kid")
            verified = False
            for jwk in jwks["keys"]:
                if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
                    continue
                if kid and jwk.get("kid") and jwk.get("kid") != kid:
                    continue
                if jwk.get("use") and jwk.get("use") != "sig":
                    continue
                n_val = jwk.get("n")
                e_val = jwk.get("e")
                if isinstance(n_val, str) and isinstance(e_val, str):
                    if _verify_rsa_pkcs1v15(alg, signing_input, signature, n_val, e_val):
                        verified = True
                        break
            if not verified:
                return None, "invalid_signature"
        else:
            return None, f"unsupported_alg:{alg}"

        now = time.time()
        skew = float(self.cfg.jwt_clock_skew_seconds)

        # exp is mandatory
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)):
            return None, "missing_exp"
        if float(exp) + skew <= now:
            return None, "token_expired"

        nbf = claims.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)) or float(nbf) - skew > now:
                return None, "token_not_yet_valid"

        if self.cfg.jwt_issuer:
            iss = claims.get("iss")
            if not isinstance(iss, str) or not constant_time_eq(iss, self.cfg.jwt_issuer):
                return None, "issuer_mismatch"

        if not _audience_matches(claims.get("aud"), self.expected_resource):
            return None, "audience_mismatch"

        sub = str(claims.get("sub") or claims.get("client_id") or "unknown")
        cid = str(claims.get("client_id") or claims.get("azp") or sub)
        scopes = _extract_scopes(claims)

        return (
            VerifiedToken(
                subject=sub,
                client_id=cid,
                scopes=scopes,
                resource=self.expected_resource,
                token_id=token_fingerprint(token),
                exp=float(exp),
            ),
            "ok",
        )

    def verify_introspection(self, token: str) -> Tuple[Optional[VerifiedToken], str]:
        if not self.cfg.introspection_url:
            return None, "introspection_not_configured"
        cache_key = sha256_hex(token)
        now = time.time()
        with self._lock:
            cached = self._introspection_cache.get(cache_key)
            if cached and cached[1] > now:
                vt = cached[0]
                return (vt, "ok") if vt is not None else (None, "inactive_token")

        headers: Dict[str, str] = {"Content-Type": "application/x-www-form-urlencoded"}
        form: Dict[str, str] = {"token": token, "token_type_hint": "access_token"}
        if self.cfg.introspection_client_id and self.cfg.introspection_client_secret:
            creds = f"{self.cfg.introspection_client_id}:{self.cfg.introspection_client_secret}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(creds).decode("ascii")
        elif self.cfg.introspection_client_id:
            form["client_id"] = self.cfg.introspection_client_id

        try:
            status, body = _ssrf_safe_http_request(
                self.cfg.introspection_url,
                method="POST",
                headers=headers,
                body=urlencode(form).encode("utf-8"),
                timeout=5.0,
                allow_private=self.cfg.allow_private_idp,
            )
        except Exception as exc:
            return None, f"introspection_error:{exc}"

        if status != 200:
            return None, f"introspection_http_{status}"

        try:
            data = json.loads(body.decode("utf-8"))
        except Exception:
            return None, "introspection_invalid_json"

        if not isinstance(data, dict) or data.get("active") is not True:
            self._cache_put(cache_key, None, now + min(5.0, float(self.cfg.introspection_cache_ttl_seconds)))
            return None, "inactive_token"

        if not _audience_matches(data.get("aud"), self.expected_resource):
            return None, "audience_mismatch"

        exp_val = float(data.get("exp") or (now + self.cfg.introspection_cache_ttl_seconds))
        if exp_val <= now:
            return None, "token_expired"

        vt = VerifiedToken(
            subject=str(data.get("sub") or data.get("username") or data.get("client_id") or "unknown"),
            client_id=str(data.get("client_id") or data.get("sub") or "unknown"),
            scopes=_extract_scopes(data),
            resource=self.expected_resource,
            token_id=token_fingerprint(token),
            exp=exp_val,
        )
        cache_until = min(exp_val, now + float(self.cfg.introspection_cache_ttl_seconds))
        self._cache_put(cache_key, vt, cache_until)
        return vt, "ok"

    def _cache_put(self, key: str, val: Optional[VerifiedToken], until: float) -> None:
        with self._lock:
            if len(self._introspection_cache) >= 4096:
                self._introspection_cache.clear()
            self._introspection_cache[key] = (val, until)
