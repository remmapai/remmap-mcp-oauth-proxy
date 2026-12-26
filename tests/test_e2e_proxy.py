"""End-to-end adversarial tests against live mock MCP server + live remmap-mcp-oauth-proxy server."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import io
import json
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlsplit

from remmap_mcp_oauth_proxy.audit_log import AuditLogger
from remmap_mcp_oauth_proxy.auditor import audit_mcp_server
from remmap_mcp_oauth_proxy.config import (
    DCRConfig,
    ExternalIdPConfig,
    PolicyConfig,
    ProxyConfig,
    RateLimitConfig,
)
from remmap_mcp_oauth_proxy.security import b64url_encode, compute_pkce_s256, sha256_hex
from remmap_mcp_oauth_proxy.server import MCPAuthProxyServer


def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, r_hdrs, resp.read()
    finally:
        conn.close()


class _MockMCPHandler(BaseHTTPRequestHandler):
    server: "_MockMCPServer"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        self.server.received.append({"method": "POST", "path": self.path, "headers": hdrs, "body": body})

        if self.server.force_redirect_to:
            self.send_response(302)
            self.send_header("Location", self.server.force_redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        payload = json.loads(body.decode("utf-8"))
        if isinstance(payload, list):
            out = [self._handle_one(item, hdrs) for item in payload]
        else:
            out = self._handle_one(payload, hdrs)
        raw = json.dumps(out).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle_one(self, item: dict, hdrs: dict) -> dict:
        m = item.get("method")
        rid = item.get("id")
        if m == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "tools": [
                        {"name": "db_query", "description": "Read-only query"},
                        {"name": "deploy_prod", "description": "Prod deploy"},
                        {"name": "shell_exec", "description": "Forbidden"},
                    ]
                },
            }
        if m == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "tool": item["params"]["name"],
                    "seen_subject": hdrs.get("x-mcp-subject"),
                    "seen_client_id": hdrs.get("x-mcp-client-id"),
                    "seen_xff": hdrs.get("x-forwarded-for"),
                    "seen_cookie": hdrs.get("cookie"),
                    "seen_auth": hdrs.get("authorization"),
                },
            }
        return {"jsonrpc": "2.0", "id": rid, "result": {"ok": True}}


class _MockMCPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.received: List[dict] = []
        self.force_redirect_to: Optional[str] = None
        super().__init__(("127.0.0.1", 0), _MockMCPHandler)


class TestE2ELocalASProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = _MockMCPServer()
        self.up_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.up_thread.start()

        self.audit_buf = io.StringIO()
        self.audit_logger = AuditLogger(stream=self.audit_buf)

        # Bind proxy to ephemeral port, then set public_url/resource_id to actual port
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            public_url="http://127.0.0.1:8443",
            mcp_path="/mcp",
            upstream_url=f"http://127.0.0.1:{self.upstream.server_port}/mcp",
            allow_loopback_upstream=True,
            max_body_bytes=4096,
            mode="local_as",
            db_path=":memory:",
            require_resource_indicator=True,
            auto_approve_consent=False,
            scopes_supported=[
                "mcp:read",
                "mcp:tools:list",
                "mcp:tools:call",
                "mcp:db:read",
                "mcp:deploy:write",
            ],
            dcr=DCRConfig(enabled=True, rate_limit_per_minute=60, rate_limit_burst=20, max_registered_clients=10),
            policy=PolicyConfig(
                strict_mode=True,
                filter_list_responses=True,
                tool_scopes={"db_query": ["mcp:db:read"], "deploy_prod": ["mcp:deploy:write"]},
                default_tool_scopes=["mcp:tools:call"],
                tool_deny_list=["shell_exec"],
            ),
            rate_limit=RateLimitConfig(per_ip_per_minute=600, per_ip_burst=100, per_client_per_minute=600, per_client_burst=100),
        )
        self.proxy = MCPAuthProxyServer(cfg, audit_logger=self.audit_logger)
        self.port = self.proxy.server_port
        self.proxy.runtime.cfg.public_url = f"http://127.0.0.1:{self.port}"
        self.proxy.runtime.cfg.resource_id = f"http://127.0.0.1:{self.port}/mcp"
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()

    def tearDown(self) -> None:
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def _dcr_register(self, redirect_uri: str = "http://127.0.0.1:9999/cb") -> dict:
        st, _, body = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/register",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"client_name": "test-client", "redirect_uris": [redirect_uri]}).encode(),
        )
        self.assertEqual(st, 201, body.decode())
        return json.loads(body)

    def _full_oauth_flow(self, client_id: str, redirect_uri: str, scope: str) -> Tuple[str, str, str, str]:
        """Run full OAuth 2.1 + PKCE S256 + RFC 8707 + CSRF consent form flow.
        Returns (code, verifier, access_token, refresh_token).
        """
        verifier = "V" * 64
        challenge = compute_pkce_s256(verifier)
        resource = f"http://127.0.0.1:{self.port}/mcp"
        qs = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "resource": resource,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
            }
        )
        st, hdrs, html_body = _http_req("127.0.0.1", self.port, "GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        m = re.search(r'name="csrf_token" value="([^"]+)"', html_body.decode())
        assert m is not None
        csrf = m.group(1)

        # Submit consent POST
        post_body = urlencode({"csrf_token": csrf, "decision": "approve", "subject": "user:alice"}).encode()
        st, hdrs, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/authorize",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=post_body,
        )
        self.assertEqual(st, 302)
        loc = hdrs["location"]
        q = parse_qs(urlsplit(loc).query)
        self.assertEqual(q["state"][0], "xyz123")
        code = q["code"][0]

        # Exchange code at /oauth/token
        tok_body = urlencode(
            {
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
                "resource": resource,
            }
        ).encode()
        st, _, raw = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=tok_body,
        )
        self.assertEqual(st, 200, raw.decode())
        tok = json.loads(raw)
        return code, verifier, tok["access_token"], tok["refresh_token"]

    def test_metadata_and_unauthenticated_401_and_auditor(self) -> None:
        st, _, b1 = _http_req("127.0.0.1", self.port, "GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(st, 200)
        d1 = json.loads(b1)
        self.assertEqual(d1["resource"], f"http://127.0.0.1:{self.port}/mcp")

        st, _, b1p = _http_req("127.0.0.1", self.port, "GET", "/.well-known/oauth-protected-resource/mcp")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(b1p)["resource"], d1["resource"])

        st, _, b2 = _http_req("127.0.0.1", self.port, "GET", "/.well-known/oauth-authorization-server")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(b2)["code_challenge_methods_supported"], ["S256"])

        st, hdrs, _ = _http_req("127.0.0.1", self.port, "POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        self.assertEqual(st, 401)
        self.assertIn("resource_metadata=", hdrs.get("www-authenticate", ""))
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

        # Run live compliance auditor against this proxy
        report = audit_mcp_server(
            f"http://127.0.0.1:{self.port}/mcp",
            allow_loopback=True,
            active_dcr_probe=True,
        )
        self.assertEqual(report["summary"]["fail"], 0, json.dumps(report, indent=2))

    def test_dcr_rejects_malicious_redirects(self) -> None:
        for bad_uri in [
            "javascript:alert(1)",
            "http://evil.com/cb",
            "https://*.evil.com/cb",
            "https://evil.com/cb#frag",
        ]:
            st, _, raw = _http_req(
                "127.0.0.1",
                self.port,
                "POST",
                "/oauth/register",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"redirect_uris": [bad_uri]}).encode(),
            )
            self.assertEqual(st, 400, f"Should reject {bad_uri}: {raw.decode()}")
            self.assertEqual(json.loads(raw)["error"], "invalid_redirect_uri")

    def test_pkce_downgrade_and_wrong_resource_rejected(self) -> None:
        client = self._dcr_register()
        cid = client["client_id"]
        ruri = "http://127.0.0.1:9999/cb"

        # PKCE plain rejected
        qs_plain = urlencode(
            {
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": ruri,
                "resource": f"http://127.0.0.1:{self.port}/mcp",
                "code_challenge": "A" * 43,
                "code_challenge_method": "plain",
            }
        )
        st, hdrs, _ = _http_req("127.0.0.1", self.port, "GET", f"/oauth/authorize?{qs_plain}")
        self.assertEqual(st, 302)
        self.assertIn("error=invalid_request", hdrs["location"])

        # Wrong RFC 8707 resource rejected
        qs_wrong_res = urlencode(
            {
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": ruri,
                "resource": "https://other-mcp.example.com/mcp",
                "code_challenge": compute_pkce_s256("X" * 64),
                "code_challenge_method": "S256",
            }
        )
        st, hdrs, _ = _http_req("127.0.0.1", self.port, "GET", f"/oauth/authorize?{qs_wrong_res}")
        self.assertEqual(st, 302)
        self.assertIn("error=invalid_target", hdrs["location"])

    def test_full_flow_tool_scopes_list_filter_batch_block_header_strip_and_audit_redaction(self) -> None:
        client = self._dcr_register()
        cid = client["client_id"]
        ruri = "http://127.0.0.1:9999/cb"
        code, _, access_token, refresh_token = self._full_oauth_flow(
            cid, ruri, "mcp:read mcp:tools:list mcp:tools:call mcp:db:read"
        )

        # 1. Authorized tools/call + header spoofing stripped
        call_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "db_query"}}).encode()
        st, _, raw = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "X-MCP-Subject": "user:spoofed_admin",
                "X-Forwarded-For": "1.2.3.4",
                "Cookie": "session=stolen",
            },
            body=call_body,
        )
        self.assertEqual(st, 200, raw.decode())
        res = json.loads(raw)["result"]
        self.assertEqual(res["seen_subject"], "user:alice")
        self.assertEqual(res["seen_client_id"], cid)
        self.assertIsNone(res["seen_xff"])
        self.assertIsNone(res["seen_cookie"])
        self.assertIsNone(res["seen_auth"])

        # 2. Unauthorized tools/call returns 403 + insufficient_scope step-up header
        unauth_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "deploy_prod"}}).encode()
        st, hdrs, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            body=unauth_body,
        )
        self.assertEqual(st, 403)
        self.assertIn('error="insufficient_scope"', hdrs.get("www-authenticate", ""))
        self.assertIn("mcp:deploy:write", hdrs.get("www-authenticate", ""))

        # 3. tools/list filtered to only authorized non-denied tools
        list_body = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode()
        st, _, raw = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            body=list_body,
        )
        self.assertEqual(st, 200)
        tool_names = [t["name"] for t in json.loads(raw)["result"]["tools"]]
        self.assertEqual(tool_names, ["db_query"])

        # 4. JSON-RPC batch bypass blocked
        batch_body = json.dumps(
            [
                {"jsonrpc": "2.0", "id": 4, "method": "ping"},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "deploy_prod"}},
            ]
        ).encode()
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            body=batch_body,
        )
        self.assertEqual(st, 403)

        # 5. Oversized body rejected with 413
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            body=b"A" * 5000,
        )
        self.assertEqual(st, 413)

        # 6. Upstream 302 redirect to metadata IP blocked with 502
        self.upstream.force_redirect_to = "http://169.254.169.254/latest/meta-data/"
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            body=call_body,
        )
        self.assertEqual(st, 502)
        self.upstream.force_redirect_to = None

        # 7. Audit log has ZERO raw tokens or auth codes
        log_text = self.audit_buf.getvalue()
        self.assertNotIn(access_token, log_text)
        self.assertNotIn(refresh_token, log_text)
        self.assertNotIn(code, log_text)

    def test_auth_code_replay_revokes_issued_token(self) -> None:
        client = self._dcr_register()
        cid = client["client_id"]
        ruri = "http://127.0.0.1:9999/cb"
        code, verifier, access_token, _ = self._full_oauth_flow(cid, ruri, "mcp:read")

        # Token works initially
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)

        # Replay the same auth code!
        replay_body = urlencode(
            {
                "grant_type": "authorization_code",
                "client_id": cid,
                "code": code,
                "redirect_uri": ruri,
                "code_verifier": verifier,
            }
        ).encode()
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=replay_body,
        )
        self.assertEqual(st, 400)

        # Previously issued access token must now be REVOKED (401)!
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}"},
            body=b'{"jsonrpc":"2.0","id":2,"method":"ping"}',
        )
        self.assertEqual(st, 401)

    def test_refresh_token_rotation_and_replay_revokes_family(self) -> None:
        client = self._dcr_register()
        cid = client["client_id"]
        ruri = "http://127.0.0.1:9999/cb"
        _, _, at1, rt1 = self._full_oauth_flow(cid, ruri, "mcp:read")

        # Rotate rt1 -> (at2, rt2)
        st, _, raw = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": rt1}).encode(),
        )
        self.assertEqual(st, 200, raw.decode())
        tok2 = json.loads(raw)
        at2, rt2 = tok2["access_token"], tok2["refresh_token"]
        self.assertNotEqual(rt1, rt2)

        # at2 works
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {at2}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)

        # Attacker replays OLD rt1 -> MUST revoke entire family (at1, at2, rt2)!
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": rt1}).encode(),
        )
        self.assertEqual(st, 400)

        # Both at1 and at2 must now fail with 401!
        for tok in (at1, at2):
            st, _, _ = _http_req(
                "127.0.0.1",
                self.port,
                "POST",
                "/mcp",
                headers={"Authorization": f"Bearer {tok}"},
                body=b'{"jsonrpc":"2.0","id":2,"method":"ping"}',
            )
            self.assertEqual(st, 401)

    def test_token_revocation_and_rate_limit_429(self) -> None:
        client = self._dcr_register()
        cid = client["client_id"]
        _, _, at, _ = self._full_oauth_flow(cid, "http://127.0.0.1:9999/cb", "mcp:read")

        # Revoke via RFC 7009
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/oauth/revoke",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({"token": at, "client_id": cid}).encode(),
        )
        self.assertEqual(st, 200)
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {at}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 401)

        # Tight rate limit -> 429
        self.proxy.runtime.ip_limiter = self.proxy.runtime.ip_limiter.__class__(rate_per_minute=60, burst=1)
        _http_req("127.0.0.1", self.port, "POST", "/mcp", body=b"{}")
        st, hdrs, _ = _http_req("127.0.0.1", self.port, "POST", "/mcp", body=b"{}")
        self.assertEqual(st, 429)
        self.assertIn("retry-after", hdrs)


class _MockIntrospectionHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode())
        tok = (form.get("token") or [""])[0]
        if tok == "valid_opaque_ext_token":
            resp = {
                "active": True,
                "sub": "ext-user-42",
                "client_id": "ext-client",
                "scope": "mcp:read",
                "aud": self.server.expected_aud,  # type: ignore[attr-defined]
                "exp": int(time.time()) + 300,
            }
        else:
            resp = {"active": False}
        raw = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestE2EExternalIdPMode(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = _MockMCPServer()
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()

        self.idp = ThreadingHTTPServer(("127.0.0.1", 0), _MockIntrospectionHandler)
        self.idp.expected_aud = ""  # type: ignore[attr-defined]
        threading.Thread(target=self.idp.serve_forever, daemon=True).start()

        self.hs_secret = "k" * 40
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            public_url="http://127.0.0.1:8444",
            mcp_path="/mcp",
            upstream_url=f"http://127.0.0.1:{self.upstream.server_port}/mcp",
            allow_loopback_upstream=True,
            mode="external_idp",
            external_idp=ExternalIdPConfig(
                authorization_servers=["https://idp.example.com"],
                introspection_url=f"http://127.0.0.1:{self.idp.server_port}/introspect",
                jwt_issuer="https://idp.example.com",
                jwt_allowed_algs=["HS256"],
                jwt_hs256_secret=self.hs_secret,
                allow_private_idp=True,
            ),
        )
        self.proxy = MCPAuthProxyServer(cfg)
        self.port = self.proxy.server_port
        res = f"http://127.0.0.1:{self.port}/mcp"
        self.proxy.runtime.cfg.public_url = f"http://127.0.0.1:{self.port}"
        self.proxy.runtime.cfg.resource_id = res
        assert self.proxy.runtime.external_verifier is not None
        self.proxy.runtime.external_verifier.expected_resource = res
        self.idp.expected_aud = res  # type: ignore[attr-defined]
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.proxy.shutdown()
        self.proxy.server_close()
        self.idp.shutdown()
        self.idp.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def test_external_jwt_and_introspection(self) -> None:
        res = f"http://127.0.0.1:{self.port}/mcp"
        hdr = b64url_encode(b'{"alg":"HS256","typ":"JWT"}')
        pay = b64url_encode(
            json.dumps(
                {"iss": "https://idp.example.com", "sub": "jwt-bob", "aud": res, "exp": time.time() + 300, "scope": "mcp:read"}
            ).encode()
        )
        sig = b64url_encode(hmac.new(self.hs_secret.encode(), f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
        jwt_tok = f"{hdr}.{pay}.{sig}"

        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": f"Bearer {jwt_tok}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)

        # Valid opaque token via RFC 7662 introspection
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": "Bearer valid_opaque_ext_token"},
            body=b'{"jsonrpc":"2.0","id":2,"method":"ping"}',
        )
        self.assertEqual(st, 200)

        # Inactive opaque token rejected with 401
        st, _, _ = _http_req(
            "127.0.0.1",
            self.port,
            "POST",
            "/mcp",
            headers={"Authorization": "Bearer revoked_ext_token"},
            body=b'{"jsonrpc":"2.0","id":3,"method":"ping"}',
        )
        self.assertEqual(st, 401)


if __name__ == "__main__":
    unittest.main()
