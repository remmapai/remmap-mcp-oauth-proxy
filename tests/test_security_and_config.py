"""Unit tests for cryptographic primitives, PKCE, redirect URIs, RFC 8707, SSRF, JWT, audit redaction, and check-config."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import time
import unittest

from remmap_mcp_oauth_proxy.audit_log import AuditLogger
from remmap_mcp_oauth_proxy.config import (
    DCRConfig,
    ExternalIdPConfig,
    PolicyConfig,
    ProxyConfig,
    StaticClientConfig,
    check_config_security,
    config_from_dict,
    generate_starter_config,
)
from remmap_mcp_oauth_proxy.jwt_verify import ExternalTokenVerifier
from remmap_mcp_oauth_proxy.security import (
    TokenBucketLimiter,
    b64url_encode,
    compute_pkce_s256,
    normalize_resource_uri,
    validate_pkce_challenge,
    validate_redirect_uri,
    validate_resource_uri,
    validate_url_ssrf,
    verify_pkce_s256,
)


def _make_hs256_jwt(claims: dict, secret: str, header: dict | None = None) -> str:
    hdr = header or {"alg": "HS256", "typ": "JWT"}
    h_b64 = b64url_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


class TestPKCEAndRedirectAndResource(unittest.TestCase):
    def test_pkce_s256_valid_and_rejections(self) -> None:
        verifier = "A" * 64
        challenge = compute_pkce_s256(verifier)
        ok, _ = validate_pkce_challenge(challenge, "S256")
        self.assertTrue(ok)
        ok, _ = verify_pkce_s256(verifier, challenge, "S256")
        self.assertTrue(ok)

        # Reject plain & missing
        self.assertFalse(validate_pkce_challenge(challenge, "plain")[0])
        self.assertFalse(validate_pkce_challenge(challenge, None)[0])
        self.assertFalse(validate_pkce_challenge(None, "S256")[0])
        self.assertFalse(verify_pkce_s256("wrong" * 12, challenge, "S256")[0])
        self.assertFalse(verify_pkce_s256("short", challenge, "S256")[0])
        self.assertFalse(verify_pkce_s256(verifier, challenge, "plain")[0])

    def test_redirect_uri_validation(self) -> None:
        valid = [
            "https://client.example.com/callback",
            "http://127.0.0.1:8080/cb",
            "http://[::1]:9000/cb",
            "http://localhost:3000/oauth/callback",
        ]
        for u in valid:
            ok, reason = validate_redirect_uri(u)
            self.assertTrue(ok, f"Expected valid: {u} ({reason})")

        invalid = [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "http://evil.example.com/cb",
            "https://*.example.com/cb",
            "https://example.com/cb#fragment",
            "https://user:pass@example.com/cb",
            "https://evil.com\\@good.com/cb",
            "https://example.com/cb\r\nX-Injected: 1",
            "",
        ]
        for u in invalid:
            ok, _ = validate_redirect_uri(u)
            self.assertFalse(ok, f"Expected invalid: {u}")

    def test_rfc8707_resource_validation_and_normalization(self) -> None:
        ok, _, norm = validate_resource_uri("HTTPS://MCP.Example.COM:443/mcp/")
        self.assertTrue(ok)
        self.assertEqual(norm, "https://mcp.example.com/mcp")
        self.assertEqual(normalize_resource_uri("https://mcp.example.com/mcp"), norm)

        # Reject fragment and non-loopback HTTP
        self.assertFalse(validate_resource_uri("https://mcp.example.com/mcp#frag")[0])
        self.assertFalse(validate_resource_uri("http://mcp.example.com/mcp")[0])
        self.assertTrue(validate_resource_uri("http://127.0.0.1:8443/mcp", allow_http_loopback=True)[0])

    def test_ssrf_guard(self) -> None:
        self.assertFalse(validate_url_ssrf("http://169.254.169.254/latest/meta-data", allow_loopback=True, allow_private=True, allow_http=True)[0])
        self.assertFalse(validate_url_ssrf("http://100.100.100.200/latest", allow_loopback=True, allow_private=True, allow_http=True)[0])
        self.assertFalse(validate_url_ssrf("http://[fd00:ec2::254]/latest", allow_loopback=True, allow_private=True, allow_http=True)[0])
        self.assertFalse(validate_url_ssrf("https://10.0.0.5/mcp", allow_loopback=False, allow_private=False)[0])
        self.assertFalse(validate_url_ssrf("http://127.0.0.1:9000/mcp", allow_loopback=False, allow_http=True)[0])
        self.assertTrue(validate_url_ssrf("http://127.0.0.1:9000/mcp", allow_loopback=True, allow_http=True)[0])


class TestJWTVerification(unittest.TestCase):
    def test_hs256_valid_and_adversarial_rejections(self) -> None:
        secret = "s" * 40
        res = "https://mcp.example.com/mcp"
        ext = ExternalIdPConfig(
            jwt_issuer="https://idp.example.com",
            jwt_allowed_algs=["HS256"],
            jwt_hs256_secret=secret,
        )
        verifier = ExternalTokenVerifier(ext, res)

        now = time.time()
        good = _make_hs256_jwt(
            {"iss": "https://idp.example.com", "sub": "alice", "aud": res, "exp": now + 300, "scope": "mcp:read mcp:tools:list"},
            secret,
        )
        vt, reason = verifier.verify_jwt(good)
        self.assertEqual(reason, "ok")
        assert vt is not None
        self.assertEqual(vt.subject, "alice")
        self.assertEqual(vt.scopes, ["mcp:read", "mcp:tools:list"])

        # Reject alg: none
        none_tok = (
            b64url_encode(b'{"alg":"none","typ":"JWT"}')
            + "."
            + b64url_encode(json.dumps({"iss": "https://idp.example.com", "sub": "admin", "aud": res, "exp": now + 300}).encode())
            + "."
        )
        self.assertIsNone(verifier.verify_jwt(none_tok)[0])

        # Reject wrong audience (RFC 8707 anti-confused-deputy)
        wrong_aud = _make_hs256_jwt(
            {"iss": "https://idp.example.com", "sub": "alice", "aud": "https://other-server.example.com/mcp", "exp": now + 300},
            secret,
        )
        self.assertEqual(verifier.verify_jwt(wrong_aud)[1], "audience_mismatch")

        # Reject expired token
        expired = _make_hs256_jwt(
            {"iss": "https://idp.example.com", "sub": "alice", "aud": res, "exp": now - 120},
            secret,
        )
        self.assertEqual(verifier.verify_jwt(expired)[1], "token_expired")

        # Reject wrong issuer
        wrong_iss = _make_hs256_jwt(
            {"iss": "https://evil-idp.example.com", "sub": "alice", "aud": res, "exp": now + 300},
            secret,
        )
        self.assertEqual(verifier.verify_jwt(wrong_iss)[1], "issuer_mismatch")

        # Reject algorithm confusion when only RS256 is allowed
        rs_only = ExternalTokenVerifier(
            ExternalIdPConfig(jwt_allowed_algs=["RS256"], jwt_hs256_secret=secret),
            res,
        )
        self.assertIn("disallowed_alg", rs_only.verify_jwt(good)[1])


class TestConfigAndAuditAndRateLimit(unittest.TestCase):
    def test_starter_config_passes_security_check(self) -> None:
        cfg = config_from_dict(generate_starter_config())
        findings = check_config_security(cfg)
        high_or_crit = [f for f in findings if f.severity in ("HIGH", "CRITICAL")]
        self.assertEqual(high_or_crit, [])

    def test_check_config_catches_insecure_settings(self) -> None:
        bad = ProxyConfig(
            public_url="http://mcp.public.example.com",
            require_resource_indicator=False,
            auto_approve_consent=True,
            scopes_supported=["mcp:*"],
            dcr=DCRConfig(enabled=True, rate_limit_per_minute=500, max_registered_clients=5000, require_initial_access_token=True),
            policy=PolicyConfig(strict_mode=False),
            static_clients=[StaticClientConfig(client_id="c1", redirect_uris=["javascript:alert(1)"])],
        )
        ids = {f.rule_id for f in check_config_security(bad)}
        for expected in ("CFG001", "CFG003", "CFG004", "CFG005", "CFG006", "CFG007", "CFG008", "CFG011", "CFG013"):
            self.assertIn(expected, ids)

    def test_audit_log_never_leaks_raw_secrets(self) -> None:
        buf = io.StringIO()
        logger = AuditLogger(stream=buf)
        raw_tok = "mcp_at_SUPER_SECRET_RAW_TOKEN_VALUE_12345"
        logger.log(
            "test_event",
            token=raw_tok,
            extra={"client_secret": "MY_RAW_CLIENT_SECRET", "code_verifier": "MY_RAW_VERIFIER"},
        )
        written = buf.getvalue()
        self.assertNotIn(raw_tok, written)
        self.assertNotIn("MY_RAW_CLIENT_SECRET", written)
        self.assertNotIn("MY_RAW_VERIFIER", written)
        rec = json.loads(written)
        self.assertTrue(rec["token_id"].startswith("sha256:"))

    def test_rate_limiter_enforces_burst(self) -> None:
        rl = TokenBucketLimiter(rate_per_minute=60.0, burst=2)
        self.assertTrue(rl.allow("1.2.3.4")[0])
        self.assertTrue(rl.allow("1.2.3.4")[0])
        allowed, retry = rl.allow("1.2.3.4")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)


if __name__ == "__main__":
    unittest.main()
