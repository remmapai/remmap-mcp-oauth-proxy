"""Additional adversarial tests: RS256 pure-stdlib JWKS, DCR IAT & cap, confidential clients, CSRF replay, SSE scopes."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import threading
import time
import unittest
from urllib.parse import urlencode

from remmap_mcp_oauth_proxy.config import DCRConfig, ExternalIdPConfig, PolicyConfig, ProxyConfig
from remmap_mcp_oauth_proxy.jwt_verify import ExternalTokenVerifier
from remmap_mcp_oauth_proxy.security import b64url_encode, compute_pkce_s256, sha256_hex
from remmap_mcp_oauth_proxy.server import MCPAuthProxyServer


def _is_probable_prime(n: int) -> bool:
    if n < 2 or n % 2 == 0:
        return n == 2
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _next_prime(start: int) -> int:
    cand = start | 1
    while not _is_probable_prime(cand):
        cand += 2
    return cand


def _http_req(port: int, method: str, path: str, *, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


class TestAdversarialHardening(unittest.TestCase):
    def test_pure_stdlib_rs256_jwks_verification(self) -> None:
        # Generate a real 1024-bit RSA keypair purely in Python stdlib
        p = _next_prime((1 << 511) + 0x123456789ABCDEF)
        q = _next_prime((1 << 511) + 0xFEDCBA987654321)
        n = p * q
        e = 65537
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        k = (n.bit_length() + 7) // 8

        n_b64 = b64url_encode(n.to_bytes(k, "big"))
        e_b64 = b64url_encode(e.to_bytes((e.bit_length() + 7) // 8, "big"))

        res = "https://mcp.example.com/mcp"
        hdr = b64url_encode(json.dumps({"alg": "RS256", "kid": "k1", "typ": "JWT"}, separators=(",", ":")).encode())
        pay = b64url_encode(
            json.dumps(
                {"iss": "https://idp.example.com", "sub": "rsa-user", "aud": res, "exp": time.time() + 300, "scope": "mcp:read"},
                separators=(",", ":"),
            ).encode()
        )
        signing_input = f"{hdr}.{pay}".encode("ascii")
        digest = hashlib.sha256(signing_input).digest()
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        t = prefix + digest
        em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
        sig_int = pow(int.from_bytes(em, "big"), d, n)
        sig_b64 = b64url_encode(sig_int.to_bytes(k, "big"))
        jwt_tok = f"{hdr}.{pay}.{sig_b64}"

        verifier = ExternalTokenVerifier(
            ExternalIdPConfig(
                jwt_issuer="https://idp.example.com",
                jwt_allowed_algs=["RS256"],
                jwt_jwks={"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "n": n_b64, "e": e_b64}]},
            ),
            res,
        )
        vt, reason = verifier.verify_jwt(jwt_tok)
        self.assertEqual(reason, "ok")
        assert vt is not None
        self.assertEqual(vt.subject, "rsa-user")

        # Tampered payload must fail signature check
        tampered_pay = b64url_encode(
            json.dumps(
                {"iss": "https://idp.example.com", "sub": "admin", "aud": res, "exp": time.time() + 300, "scope": "mcp:admin"},
                separators=(",", ":"),
            ).encode()
        )
        self.assertEqual(verifier.verify_jwt(f"{hdr}.{tampered_pay}.{sig_b64}")[1], "invalid_signature")

    def test_dcr_initial_access_token_cap_confidential_client_and_csrf_replay(self) -> None:
        iat = "super_secret_initial_access_token"
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            public_url="http://127.0.0.1:8445",
            upstream_url="http://127.0.0.1:1/mcp",
            allow_loopback_upstream=True,
            mode="local_as",
            auto_approve_consent=False,
            dcr=DCRConfig(
                enabled=True,
                require_initial_access_token=True,
                initial_access_token_sha256=sha256_hex(iat),
                rate_limit_per_minute=60,
                rate_limit_burst=20,
                max_registered_clients=1,
            ),
            policy=PolicyConfig(require_scopes_for_sse=["mcp:sse"]),
            scopes_supported=["mcp:read", "mcp:sse"],
        )
        srv = MCPAuthProxyServer(cfg)
        port = srv.server_port
        srv.runtime.cfg.public_url = f"http://127.0.0.1:{port}"
        srv.runtime.cfg.resource_id = f"http://127.0.0.1:{port}/mcp"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            reg_body = json.dumps(
                {
                    "client_name": "conf-client",
                    "redirect_uris": ["http://127.0.0.1:9876/cb"],
                    "token_endpoint_auth_method": "client_secret_basic",
                }
            ).encode()
            st, _, _ = _http_req(port, "POST", "/oauth/register", headers={"Content-Type": "application/json"}, body=reg_body)
            self.assertEqual(st, 401)

            st, _, raw = _http_req(
                port,
                "POST",
                "/oauth/register",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {iat}"},
                body=reg_body,
            )
            self.assertEqual(st, 201, raw.decode())
            c = json.loads(raw)
            cid, csec = c["client_id"], c["client_secret"]

            st, _, _ = _http_req(
                port,
                "POST",
                "/oauth/register",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {iat}"},
                body=reg_body,
            )
            self.assertEqual(st, 403)

            st, _, _ = _http_req(
                port,
                "POST",
                "/oauth/authorize",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"csrf_token": "bogus_csrf", "decision": "approve"}).encode(),
            )
            self.assertEqual(st, 400)

            st, _, _ = _http_req(
                port,
                "POST",
                "/oauth/token",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"grant_type": "authorization_code", "client_id": cid, "code": "x"}).encode(),
            )
            self.assertEqual(st, 401)

            basic = base64.b64encode(f"{cid}:{csec}".encode()).decode()
            st, _, _ = _http_req(
                port,
                "POST",
                "/oauth/token",
                headers={"Content-Type": "application/x-www-form-urlencoded", "Authorization": f"Basic {basic}"},
                body=urlencode({"grant_type": "authorization_code", "code": "unknown"}).encode(),
            )
            self.assertEqual(st, 400)

            assert srv.runtime.store is not None
            verifier = "Z" * 64
            code = srv.runtime.store.create_auth_code(
                client_id=cid,
                subject="user:sse",
                redirect_uri="http://127.0.0.1:9876/cb",
                scopes=["mcp:read"],
                resource=f"http://127.0.0.1:{port}/mcp",
                code_challenge=compute_pkce_s256(verifier),
                code_challenge_method="S256",
                ttl_seconds=60,
            )
            at, _, _, _ = srv.runtime.store.mark_auth_code_used_and_issue_tokens(
                code=code, access_ttl=300, refresh_ttl=600
            )
            st, hdrs, _ = _http_req(port, "GET", "/mcp", headers={"Authorization": f"Bearer {at}"})
            self.assertEqual(st, 403)
            self.assertIn('error="insufficient_scope"', hdrs.get("www-authenticate", ""))
            self.assertIn("mcp:sse", hdrs.get("www-authenticate", ""))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
