"""HTTP server implementing OAuth 2.1 AS/RS + PAR + MCP Streamable HTTP reverse proxy."""

from __future__ import annotations

import base64
import html
import json
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from . import __version__
from .audit_log import AuditLogger
from .config import ProxyConfig
from .jwt_verify import ExternalTokenVerifier
from .policy import MCPPolicyEngine, ToolSecurityAlert
from .proxy import UpstreamProxy, UpstreamProxyError
from .security import (
    is_loopback_host,
    CONSENT_SECURITY_HEADERS,
    SECURITY_HEADERS,
    TokenBucketLimiter,
    build_www_authenticate,
    constant_time_eq,
    has_control_chars,
    sha256_hex,
    token_fingerprint,
    validate_origin_header,
    validate_pkce_challenge,
    validate_redirect_uri,
    validate_resource_uri,
    verify_pkce_s256,
)
from .store import OAuthStore


class MCPAuthProxyRuntime:
    """Shared runtime state for all handler threads."""

    def __init__(self, cfg: ProxyConfig, audit_logger: Optional[AuditLogger] = None) -> None:
        self.cfg = cfg
        self.audit = audit_logger or AuditLogger(path=cfg.audit_log_path)
        self.store: Optional[OAuthStore] = None
        self.external_verifier: Optional[ExternalTokenVerifier] = None
        if cfg.mode == "local_as":
            self.store = OAuthStore(cfg.db_path)
            if cfg.static_clients:
                self.store.seed_static_clients(cfg.static_clients)
        elif cfg.mode == "external_idp":
            self.external_verifier = ExternalTokenVerifier(cfg.external_idp, cfg.resource_id)
        else:
            raise ValueError(f"Unsupported mode: {cfg.mode}")

        self.policy = MCPPolicyEngine(cfg.policy)
        self.upstream = UpstreamProxy(cfg)
        self.ip_limiter = TokenBucketLimiter(cfg.rate_limit.per_ip_per_minute, cfg.rate_limit.per_ip_burst)
        self.client_limiter = TokenBucketLimiter(
            cfg.rate_limit.per_client_per_minute,
            cfg.rate_limit.per_client_burst,
        )
        self.dcr_limiter = TokenBucketLimiter(cfg.dcr.rate_limit_per_minute, cfg.dcr.rate_limit_burst)
        self.tool_limiters: Dict[str, TokenBucketLimiter] = {}
        for tname, tcfg in cfg.policy.tool_rate_limits.items():
            if isinstance(tcfg, dict):
                pm = float(tcfg.get("per_minute", 30.0))
                burst = int(tcfg.get("burst", 5))
                self.tool_limiters[tname] = TokenBucketLimiter(pm, burst)

    def close(self) -> None:
        if self.store is not None:
            self.store.close()
        self.audit.close()


class _PayloadTooLarge(Exception):
    pass


class _BadFraming(Exception):
    pass


class _MCPProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "MCPAuthProxyServer"

    def setup(self) -> None:
        super().setup()
        try:
            self.request.settimeout(float(self.cfg.request_timeout_seconds))
        except Exception:
            pass

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @property
    def rt(self) -> MCPAuthProxyRuntime:
        return self.server.runtime

    @property
    def cfg(self) -> ProxyConfig:
        return self.server.runtime.cfg

    def _client_ip(self) -> str:
        return str(self.client_address[0]) if self.client_address else "unknown"

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: Optional[List[Tuple[str, str]]] = None,
        security_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        sec = security_headers if security_headers is not None else SECURITY_HEADERS
        for k, v in sec.items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers:
                if k.lower() not in ("content-type", "content-length"):
                    self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        *,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, content_type="application/json; charset=utf-8", extra_headers=extra_headers)

    def _send_redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def _validate_request_framing(self, req_id: str, raw_path: str) -> bool:
        """Reject HTTP request smuggling (CL+TE desync), duplicate CL/Auth headers, and path traversal."""
        if ".." in raw_path or "\x00" in raw_path or "\\" in raw_path:
            self.rt.audit.log(
                "http_framing_rejected",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=raw_path[:128],
                reason="path_traversal_or_control_chars",
            )
            self._send_json(400, {"error": "invalid_request", "error_description": "Malformed request path"})
            return False

        cl_all = self.headers.get_all("Content-Length") or []
        te_all = self.headers.get_all("Transfer-Encoding") or []
        if cl_all and te_all:
            self.rt.audit.log(
                "http_framing_rejected",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=raw_path[:128],
                reason="cl_te_smuggling_desync",
            )
            self._send_json(
                400,
                {
                    "error": "invalid_request",
                    "error_description": "Ambiguous request framing: both Content-Length and Transfer-Encoding present",
                },
            )
            return False

        if len(cl_all) > 1:
            self.rt.audit.log(
                "http_framing_rejected",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=raw_path[:128],
                reason="duplicate_content_length",
            )
            self._send_json(400, {"error": "invalid_request", "error_description": "Duplicate Content-Length headers"})
            return False

        auth_all = self.headers.get_all("Authorization") or []
        if len(auth_all) > 1:
            self.rt.audit.log(
                "http_framing_rejected",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=raw_path[:128],
                reason="duplicate_authorization_header",
            )
            self._send_json(400, {"error": "invalid_request", "error_description": "Multiple Authorization headers are forbidden"})
            return False

        return True

    def _check_origin(self, req_id: str, path: str) -> bool:
        """Enforce MCP Origin header validation to block browser DNS-rebinding attacks."""
        if not self.cfg.enforce_origin_check:
            return True
        origin = self.headers.get("Origin")
        ok, reason = validate_origin_header(
            origin,
            allowed_origins=self.cfg.allowed_origins,
            public_url=self.cfg.public_url,
        )
        if not ok:
            self.rt.audit.log(
                "origin_rejected",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=path,
                reason=reason,
            )
            self._send_json(403, {"error": "forbidden_origin", "error_description": reason})
            return False
        return True

    def _read_body_bounded(self) -> bytes:
        max_b = self.cfg.max_body_bytes
        cl_hdr = self.headers.get("Content-Length")
        if cl_hdr is not None:
            try:
                length = int(cl_hdr.strip())
            except ValueError:
                raise _BadFraming("Invalid Content-Length")
            if length < 0 or length > max_b:
                raise _PayloadTooLarge(f"Content-Length {length} exceeds limit {max_b}")
            if length == 0:
                return b""
            data = self.rfile.read(length)
            if len(data) > max_b:
                raise _PayloadTooLarge("Body exceeds limit")
            return data

        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks: List[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(64)
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError:
                    raise _BadFraming("Malformed chunk size")
                if chunk_size < 0:
                    raise _BadFraming("Negative chunk size")
                if chunk_size == 0:
                    self.rfile.readline(64)
                    break
                total += chunk_size
                if total > max_b:
                    raise _PayloadTooLarge("Chunked body exceeds limit")
                chunks.append(self.rfile.read(chunk_size))
                self.rfile.read(2)  # CRLF
            return b"".join(chunks)

        return b""

    def _extract_bearer(self) -> Optional[str]:
        auth = self.headers.get("Authorization")
        if not auth:
            return None
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        tok = parts[1].strip()
        return tok if tok else None

    def _extract_basic_client(self) -> Tuple[Optional[str], Optional[str]]:
        auth = self.headers.get("Authorization")
        if not auth:
            return None, None
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return None, None
        try:
            decoded = base64.b64decode(parts[1].strip()).decode("utf-8")
            cid, secret = decoded.split(":", 1)
            return cid, secret
        except Exception:
            return None, None

    def _check_ip_rate_limit(self, req_id: str, path: str) -> bool:
        allowed, retry_after = self.rt.ip_limiter.allow(self._client_ip())
        if not allowed:
            self.rt.audit.log(
                "rate_limit_exceeded",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=path,
                reason="per_ip_limit",
            )
            self._send_json(
                429,
                {"error": "too_many_requests", "error_description": "Rate limit exceeded"},
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return False
        return True

    def _log_tool_alerts(
        self,
        alerts: List[ToolSecurityAlert],
        *,
        req_id: str,
        client_id: str,
        subject: str,
        token_id: str,
    ) -> None:
        for alert in alerts:
            self.rt.audit.log(
                f"{alert.kind}_detected",
                outcome="deny" if alert.blocked else "warn",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                subject=subject,
                token_id=token_id,
                tool_name=alert.tool_name,
                reason=alert.detail,
                extra={"blocked": alert.blocked},
            )

    # ---- Routing ----

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch()

    def _dispatch(self) -> None:
        req_id = uuid.uuid4().hex
        parsed = urlsplit(self.path)
        path = parsed.path

        if not self._validate_request_framing(req_id, path):
            return

        if path == "/healthz" and self.command in ("GET", "HEAD"):
            self._send_json(200, {"status": "ok", "mode": self.cfg.mode, "version": __version__})
            return

        # RFC 9728 Protected Resource Metadata (root and per-path)
        if (
            path == "/.well-known/oauth-protected-resource"
            or path.startswith("/.well-known/oauth-protected-resource/")
        ) and self.command in ("GET", "HEAD"):
            self._handle_protected_resource_metadata(path)
            return

        # RFC 8414 Authorization Server Metadata
        if path == "/.well-known/oauth-authorization-server" and self.command in ("GET", "HEAD"):
            if self.cfg.mode != "local_as":
                self._send_json(404, {"error": "not_found", "error_description": "External IdP mode"})
                return
            self._handle_as_metadata()
            return

        # OAuth 2.1 Local AS endpoints
        if self.cfg.mode == "local_as":
            if path == "/oauth/register" and self.command == "POST":
                if not self._check_origin(req_id, path):
                    return
                self._handle_dcr(req_id)
                return
            if path == "/oauth/par" and self.command == "POST":
                if not self._check_origin(req_id, path):
                    return
                self._handle_par(req_id)
                return
            if path == "/oauth/authorize" and self.command in ("GET", "POST"):
                if self.command == "POST" and not self._check_origin(req_id, path):
                    return
                self._handle_authorize(req_id, parsed.query)
                return
            if path == "/oauth/token" and self.command == "POST":
                if not self._check_origin(req_id, path):
                    return
                self._handle_token(req_id)
                return
            if path == "/oauth/revoke" and self.command == "POST":
                if not self._check_origin(req_id, path):
                    return
                self._handle_revoke(req_id)
                return

        # MCP Streamable HTTP endpoint
        if path == self.cfg.mcp_path and self.command in ("POST", "GET", "DELETE"):
            if not self._check_origin(req_id, path):
                return
            self._handle_mcp(req_id, parsed.query)
            return

        self._send_json(404, {"error": "not_found"})

    # ---- Metadata Endpoints ----

    def _handle_protected_resource_metadata(self, path: str) -> None:
        auth_servers = (
            [self.cfg.public_url]
            if self.cfg.mode == "local_as"
            else list(self.cfg.external_idp.authorization_servers)
        )
        resource_uri = self.cfg.resource_id
        if path.startswith("/.well-known/oauth-protected-resource/"):
            sub = path[len("/.well-known/oauth-protected-resource"):]
            if sub == self.cfg.mcp_path:
                resource_uri = self.cfg.resource_id
        payload = {
            "resource": resource_uri,
            "authorization_servers": auth_servers,
            "scopes_supported": self.cfg.scopes_supported,
            "bearer_methods_supported": ["header"],
            "resource_documentation": "https://remmap.com/tools",
        }
        self._send_json(200, payload)

    def _handle_as_metadata(self) -> None:
        pub = self.cfg.public_url
        payload: Dict[str, Any] = {
            "issuer": pub,
            "authorization_endpoint": f"{pub}/oauth/authorize",
            "token_endpoint": f"{pub}/oauth/token",
            "revocation_endpoint": f"{pub}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": self.cfg.scopes_supported,
        }
        if self.cfg.dcr.enabled:
            payload["registration_endpoint"] = f"{pub}/oauth/register"
        if self.cfg.enable_par:
            payload["pushed_authorization_request_endpoint"] = f"{pub}/oauth/par"
        self._send_json(200, payload)

    # ---- RFC 7591 Dynamic Client Registration ----

    def _handle_dcr(self, req_id: str) -> None:
        assert self.rt.store is not None
        if not self.cfg.dcr.enabled:
            self._send_json(403, {"error": "registration_disabled"})
            return

        allowed, retry_after = self.rt.dcr_limiter.allow(self._client_ip())
        if not allowed:
            self.rt.audit.log(
                "dcr_rate_limited",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                path="/oauth/register",
            )
            self._send_json(
                429,
                {"error": "too_many_requests", "error_description": "DCR rate limit exceeded"},
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return

        if self.cfg.dcr.require_initial_access_token:
            iat = self._extract_bearer()
            expected_hash = self.cfg.dcr.initial_access_token_sha256 or ""
            if not iat or not expected_hash or not constant_time_eq(sha256_hex(iat), expected_hash):
                self.rt.audit.log(
                    "dcr_register",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    reason="invalid_initial_access_token",
                )
                self._send_json(
                    401,
                    {"error": "invalid_token", "error_description": "Valid initial access token required for DCR"},
                )
                return

        if self.rt.store.count_dcr_clients() >= self.cfg.dcr.max_registered_clients:
            self.rt.audit.log(
                "dcr_register",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                reason="max_registered_clients_reached",
            )
            self._send_json(
                403,
                {"error": "registration_limit_reached", "error_description": "Maximum registered clients reached"},
            )
            return

        try:
            raw = self._read_body_bounded()
        except _PayloadTooLarge:
            self._send_json(413, {"error": "payload_too_large"})
            return
        except _BadFraming as exc:
            self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            return

        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "invalid_client_metadata", "error_description": "Invalid JSON body"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "invalid_client_metadata", "error_description": "JSON object required"})
            return

        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > 10:
            self._send_json(
                400,
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list (max 10)"},
            )
            return

        for uri in redirect_uris:
            ok, reason = validate_redirect_uri(uri)
            if not ok:
                self.rt.audit.log(
                    "dcr_register",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    reason=f"invalid_redirect_uri:{reason}",
                )
                self._send_json(400, {"error": "invalid_redirect_uri", "error_description": reason})
                return

        auth_method = str(body.get("token_endpoint_auth_method") or "none")
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            self._send_json(
                400,
                {"error": "invalid_client_metadata", "error_description": "Unsupported token_endpoint_auth_method"},
            )
            return

        req_scope_str = body.get("scope")
        if isinstance(req_scope_str, str) and req_scope_str.strip():
            req_scopes = [s for s in req_scope_str.split() if s]
            unsupported = [s for s in req_scopes if s not in self.cfg.scopes_supported]
            if unsupported:
                self._send_json(
                    400,
                    {
                        "error": "invalid_client_metadata",
                        "error_description": f"Unsupported scope(s): {' '.join(unsupported)}",
                    },
                )
                return
            allowed_scopes = req_scopes
        else:
            allowed_scopes = list(self.cfg.scopes_supported)

        raw_name = str(body.get("client_name") or "mcp-client")
        client_name = "".join(ch for ch in raw_name if not has_control_chars(ch)).strip()[:128] or "mcp-client"
        rec, secret = self.rt.store.register_dcr_client(
            client_name=client_name,
            redirect_uris=redirect_uris,
            allowed_scopes=allowed_scopes,
            token_endpoint_auth_method=auth_method,
        )
        self.rt.audit.log(
            "dcr_register",
            outcome="allow",
            request_id=req_id,
            client_ip=self._client_ip(),
            client_id=rec.client_id,
            scopes=rec.allowed_scopes,
        )
        resp_data: Dict[str, Any] = {
            "client_id": rec.client_id,
            "client_name": rec.client_name,
            "redirect_uris": rec.redirect_uris,
            "token_endpoint_auth_method": rec.token_endpoint_auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": " ".join(rec.allowed_scopes),
            "client_id_issued_at": int(rec.created_at),
        }
        if secret is not None:
            resp_data["client_secret"] = secret
            resp_data["client_secret_expires_at"] = 0
        self._send_json(201, resp_data)

    # ---- RFC 9126 Pushed Authorization Requests (PAR) ----

    def _handle_par(self, req_id: str) -> None:
        assert self.rt.store is not None
        if not self.cfg.enable_par:
            self._send_json(404, {"error": "not_found"})
            return
        if not self._check_ip_rate_limit(req_id, "/oauth/par"):
            return
        try:
            raw = self._read_body_bounded()
        except _PayloadTooLarge:
            self._send_json(413, {"error": "payload_too_large"})
            return
        except _BadFraming as exc:
            self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            return

        form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", errors="replace")).items() if v}
        basic_cid, basic_secret = self._extract_basic_client()
        form_cid = form.get("client_id", "")
        if basic_cid and form_cid and not constant_time_eq(basic_cid, form_cid):
            self._send_json(400, {"error": "invalid_request", "error_description": "Conflicting client_id in Basic auth and body"})
            return
        client_id = basic_cid or form_cid
        client_secret = basic_secret or form.get("client_secret")

        client = self.rt.store.get_client(client_id) if client_id else None
        if not client or not self.rt.store.verify_client_secret(client, client_secret):
            self._send_json(401, {"error": "invalid_client", "error_description": "Client authentication failed"})
            return

        redirect_uri = form.get("redirect_uri", "")
        if not redirect_uri or not any(constant_time_eq(redirect_uri, u) for u in client.redirect_uris):
            self._send_json(400, {"error": "invalid_request", "error_description": "redirect_uri not registered"})
            return
        if form.get("response_type") != "code":
            self._send_json(400, {"error": "unsupported_response_type", "error_description": "Only response_type=code supported"})
            return
        ok_pkce, pkce_err = validate_pkce_challenge(form.get("code_challenge"), form.get("code_challenge_method"))
        if not ok_pkce:
            self._send_json(400, {"error": "invalid_request", "error_description": pkce_err})
            return

        resource_raw = form.get("resource", "")
        if resource_raw:
            ok_res, res_err, norm_res = validate_resource_uri(resource_raw, allow_http_loopback=True)
            if not ok_res or not constant_time_eq(norm_res, self.cfg.resource_id):
                self._send_json(400, {"error": "invalid_target", "error_description": res_err or "resource mismatch"})
                return
            bound_resource = norm_res
        elif self.cfg.require_resource_indicator:
            self._send_json(400, {"error": "invalid_target", "error_description": "Missing mandatory resource parameter"})
            return
        else:
            bound_resource = self.cfg.resource_id

        scope_str = form.get("scope", "")
        req_scopes = [s for s in scope_str.split() if s] if scope_str else list(client.allowed_scopes)
        allowed_set = set(client.allowed_scopes or self.cfg.scopes_supported) & set(self.cfg.scopes_supported)
        bad_scopes = [s for s in req_scopes if s not in allowed_set]
        if bad_scopes:
            self._send_json(400, {"error": "invalid_scope", "error_description": f"Unauthorized scope(s): {' '.join(bad_scopes)}"})
            return

        par_ttl = 60
        request_uri = self.rt.store.create_par_request(
            client.client_id,
            {
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "code_challenge": form.get("code_challenge"),
                "code_challenge_method": "S256",
                "resource": bound_resource,
                "scopes": req_scopes,
                "state": form.get("state"),
            },
            ttl_seconds=par_ttl,
        )
        self.rt.audit.log(
            "par_created",
            outcome="allow",
            request_id=req_id,
            client_ip=self._client_ip(),
            client_id=client.client_id,
            scopes=req_scopes,
        )
        self._send_json(201, {"request_uri": request_uri, "expires_in": par_ttl})

    # ---- OAuth 2.1 Authorization Endpoint ----

    def _build_redirect_with_params(self, redirect_uri: str, params: Dict[str, str]) -> str:
        sp = urlsplit(redirect_uri)
        existing = parse_qs(sp.query, keep_blank_values=True)
        merged: List[Tuple[str, str]] = []
        for k, vals in existing.items():
            for v in vals:
                merged.append((k, v))
        for k, v in params.items():
            if v is not None:
                merged.append((k, v))
        return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(merged), ""))

    def _handle_authorize(self, req_id: str, query_str: str) -> None:
        assert self.rt.store is not None
        if not self._check_ip_rate_limit(req_id, "/oauth/authorize"):
            return

        if self.command == "POST":
            try:
                raw = self._read_body_bounded()
            except _PayloadTooLarge:
                self._send_json(413, {"error": "payload_too_large"})
                return
            except _BadFraming as exc:
                self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
                return
            form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", errors="replace")).items() if v}
            csrf = form.get("csrf_token", "")
            payload = self.rt.store.consume_csrf_nonce(csrf)
            if not payload:
                self.rt.audit.log(
                    "authorize_consent",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    reason="invalid_csrf_token",
                )
                self._send_json(400, {"error": "invalid_request", "error_description": "Invalid or expired CSRF token"})
                return

            decision = form.get("decision", "deny")
            redirect_uri = payload["redirect_uri"]
            state = payload.get("state")

            if self.cfg.consent_password_sha256:
                pw = form.get("password", "")
                if not constant_time_eq(sha256_hex(pw), self.cfg.consent_password_sha256):
                    self.rt.audit.log(
                        "authorize_consent",
                        outcome="deny",
                        request_id=req_id,
                        client_ip=self._client_ip(),
                        client_id=payload["client_id"],
                        reason="invalid_consent_password",
                    )
                    err_params = {"error": "access_denied", "error_description": "Authentication failed"}
                    if state:
                        err_params["state"] = state
                    self._send_redirect(self._build_redirect_with_params(redirect_uri, err_params))
                    return

            if decision != "approve":
                self.rt.audit.log(
                    "authorize_consent",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=payload["client_id"],
                    reason="user_denied",
                )
                err_params = {"error": "access_denied", "error_description": "User denied authorization"}
                if state:
                    err_params["state"] = state
                self._send_redirect(self._build_redirect_with_params(redirect_uri, err_params))
                return

            # Never trust attacker-supplied 'subject' form field on non-loopback hosts or when explicitly disabled
            allow_sub = (
                self.cfg.allow_form_subject
                if self.cfg.allow_form_subject is not None
                else is_loopback_host(urlsplit(self.cfg.public_url).hostname)
            )
            if allow_sub and form.get("subject"):
                subject = form["subject"].strip()[:128]
            else:
                subject = self.cfg.default_subject

            code = self.rt.store.create_auth_code(
                client_id=payload["client_id"],
                subject=subject,
                redirect_uri=redirect_uri,
                scopes=payload["scopes"],
                resource=payload["resource"],
                code_challenge=payload["code_challenge"],
                code_challenge_method="S256",
                ttl_seconds=self.cfg.auth_code_ttl_seconds,
            )
            self.rt.audit.log(
                "authorize_issued",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=payload["client_id"],
                subject=subject,
                scopes=payload["scopes"],
            )
            ok_params = {"code": code}
            if state:
                ok_params["state"] = state
            self._send_redirect(self._build_redirect_with_params(redirect_uri, ok_params))
            return

        # GET /oauth/authorize
        qs = {k: v[0] for k, v in parse_qs(query_str).items() if v}
        client_id = qs.get("client_id", "")

        # NEVER redirect before client_id and redirect_uri are verified!
        client = self.rt.store.get_client(client_id) if client_id else None
        if not client:
            self._send_json(400, {"error": "invalid_client", "error_description": "Unknown client_id"})
            return

        # Support RFC 9126 PAR request_uri
        request_uri = qs.get("request_uri")
        if request_uri:
            if not self.cfg.enable_par:
                self._send_json(400, {"error": "request_uri_not_supported"})
                return
            par_payload = self.rt.store.consume_par_request(request_uri, client.client_id)
            if not par_payload:
                self._send_json(400, {"error": "invalid_request_uri", "error_description": "Invalid, expired, or already used request_uri"})
                return
            redirect_uri = par_payload["redirect_uri"]
            response_type = par_payload["response_type"]
            state = par_payload.get("state")
            bound_resource = par_payload["resource"]
            req_scopes = list(par_payload["scopes"])
            code_challenge = par_payload["code_challenge"]
        else:
            redirect_uri = qs.get("redirect_uri", "")
            response_type = qs.get("response_type", "")
            state = qs.get("state")
            scope_str = qs.get("scope", "")
            resource_raw = qs.get("resource", "")
            code_challenge = qs.get("code_challenge")
            code_challenge_method = qs.get("code_challenge_method")

            if not redirect_uri or not any(constant_time_eq(redirect_uri, u) for u in client.redirect_uris):
                self.rt.audit.log(
                    "authorize_request",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client_id,
                    reason="unregistered_redirect_uri",
                )
                self._send_json(
                    400,
                    {"error": "invalid_request", "error_description": "redirect_uri does not match registered URIs"},
                )
                return

            def _redirect_err(err: str, desc: str) -> None:
                self.rt.audit.log(
                    "authorize_request",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client_id,
                    reason=f"{err}:{desc}",
                )
                params = {"error": err, "error_description": desc}
                if state:
                    params["state"] = state
                self._send_redirect(self._build_redirect_with_params(redirect_uri, params))

            if response_type != "code":
                _redirect_err("unsupported_response_type", "Only response_type=code is supported (OAuth 2.1)")
                return

            ok_pkce, pkce_err = validate_pkce_challenge(code_challenge, code_challenge_method)
            if not ok_pkce:
                _redirect_err("invalid_request", pkce_err)
                return

            if resource_raw:
                ok_res, res_err, norm_res = validate_resource_uri(resource_raw, allow_http_loopback=True)
                if not ok_res:
                    _redirect_err("invalid_target", res_err)
                    return
                if not constant_time_eq(norm_res, self.cfg.resource_id):
                    _redirect_err("invalid_target", "Requested resource does not match this MCP server")
                    return
                bound_resource = norm_res
            elif self.cfg.require_resource_indicator:
                _redirect_err("invalid_target", "Missing mandatory RFC 8707 resource parameter")
                return
            else:
                bound_resource = self.cfg.resource_id

            req_scopes = [s for s in scope_str.split() if s] if scope_str else list(client.allowed_scopes)
            allowed_set = set(client.allowed_scopes or self.cfg.scopes_supported) & set(self.cfg.scopes_supported)
            bad_scopes = [s for s in req_scopes if s not in allowed_set]
            if bad_scopes:
                _redirect_err("invalid_scope", f"Unauthorized or unknown scope(s): {' '.join(bad_scopes)}")
                return

        if self.cfg.auto_approve_consent:
            code = self.rt.store.create_auth_code(
                client_id=client.client_id,
                subject=self.cfg.default_subject,
                redirect_uri=redirect_uri,
                scopes=req_scopes,
                resource=bound_resource,
                code_challenge=code_challenge or "",
                code_challenge_method="S256",
                ttl_seconds=self.cfg.auth_code_ttl_seconds,
            )
            self.rt.audit.log(
                "authorize_issued",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client.client_id,
                subject=self.cfg.default_subject,
                scopes=req_scopes,
            )
            ok_params = {"code": code}
            if state:
                ok_params["state"] = state
            self._send_redirect(self._build_redirect_with_params(redirect_uri, ok_params))
            return

        # Render CSRF-protected HTML consent page with strict HTML escaping
        csrf_nonce = self.rt.store.create_csrf_nonce(
            {
                "client_id": client.client_id,
                "redirect_uri": redirect_uri,
                "scopes": req_scopes,
                "resource": bound_resource,
                "code_challenge": code_challenge,
                "state": state,
            }
        )
        esc = html.escape
        pw_field = (
            '<label>Passphrase: <input type="password" name="password" required /></label><br/>'
            if self.cfg.consent_password_sha256
            else ""
        )
        scope_items = "".join(f"<li><code>{esc(s)}</code></li>" for s in req_scopes)
        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize MCP Client</title>
<style>body{{font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:0 16px;}}
.card{{border:1px solid #ddd;border-radius:8px;padding:24px;}}button{{padding:8px 16px;margin-right:8px;}}</style>
</head><body><div class="card">
<h2>Authorize MCP Access</h2>
<p>Client <strong>{esc(client.client_name or client.client_id)}</strong> requests access to:</p>
<p><code>{esc(bound_resource)}</code></p>
<p>Requested scopes:</p><ul>{scope_items}</ul>
<form method="POST" action="/oauth/authorize">
<input type="hidden" name="csrf_token" value="{esc(csrf_nonce)}" />
{pw_field}
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form></div></body></html>"""
        self._send_bytes(
            200,
            page.encode("utf-8"),
            content_type="text/html; charset=utf-8",
            security_headers=CONSENT_SECURITY_HEADERS,
        )

    # ---- OAuth 2.1 Token Endpoint ----

    def _handle_token(self, req_id: str) -> None:
        assert self.rt.store is not None
        if not self._check_ip_rate_limit(req_id, "/oauth/token"):
            return

        try:
            raw = self._read_body_bounded()
        except _PayloadTooLarge:
            self._send_json(413, {"error": "payload_too_large"})
            return
        except _BadFraming as exc:
            self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            return

        form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", errors="replace")).items() if v}
        basic_cid, basic_secret = self._extract_basic_client()
        form_cid = form.get("client_id", "")
        if basic_cid and form_cid and not constant_time_eq(basic_cid, form_cid):
            self._send_json(400, {"error": "invalid_request", "error_description": "Conflicting client_id in Basic auth and body"})
            return
        client_id = basic_cid or form_cid
        client_secret = basic_secret or form.get("client_secret")

        client = self.rt.store.get_client(client_id) if client_id else None
        if not client or not self.rt.store.verify_client_secret(client, client_secret):
            self.rt.audit.log(
                "token_request",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id or "unknown",
                reason="invalid_client",
            )
            self._send_json(401, {"error": "invalid_client", "error_description": "Client authentication failed"})
            return

        grant_type = form.get("grant_type", "")

        if grant_type == "authorization_code":
            code = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier")
            resource_raw = form.get("resource", "")

            if not code:
                self._send_json(400, {"error": "invalid_request", "error_description": "Missing code"})
                return

            rec = self.rt.store.lookup_auth_code(code)
            if not rec:
                self.rt.audit.log(
                    "token_exchange",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    reason="unknown_auth_code",
                )
                self._send_json(400, {"error": "invalid_grant", "error_description": "Invalid authorization code"})
                return

            if rec["used_at"] is not None:
                revoked = 0
                if rec.get("token_family_id"):
                    revoked = self.rt.store.revoke_family(rec["token_family_id"])
                self.rt.audit.log(
                    "auth_code_replay_detected",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    subject=rec["subject"],
                    reason="auth_code_already_used_family_revoked",
                    extra={"token_family_id": rec.get("token_family_id"), "revoked_tokens": revoked},
                )
                self._send_json(
                    400,
                    {"error": "invalid_grant", "error_description": "Authorization code replay detected; tokens revoked"},
                )
                return

            if float(rec["expires_at"]) <= time.time():
                self._send_json(400, {"error": "invalid_grant", "error_description": "Authorization code expired"})
                return

            if not constant_time_eq(rec["client_id"], client.client_id):
                self._send_json(400, {"error": "invalid_grant", "error_description": "client_id mismatch"})
                return

            if not redirect_uri or not constant_time_eq(rec["redirect_uri"], redirect_uri):
                self._send_json(400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
                return

            if resource_raw:
                ok_res, res_err, norm_res = validate_resource_uri(resource_raw, allow_http_loopback=True)
                if not ok_res or not constant_time_eq(norm_res, rec["resource"]):
                    self._send_json(400, {"error": "invalid_target", "error_description": "resource mismatch"})
                    return

            ok_pkce, pkce_err = verify_pkce_s256(
                code_verifier,
                rec["code_challenge"],
                rec["code_challenge_method"],
            )
            if not ok_pkce:
                self.rt.audit.log(
                    "token_exchange",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    reason=f"pkce_failed:{pkce_err}",
                )
                self._send_json(400, {"error": "invalid_grant", "error_description": pkce_err})
                return

            # Atomic single-use CAS: defeats concurrent auth-code replay races
            ex_status, ex_data = self.rt.store.exchange_auth_code_atomic(
                code=code,
                access_ttl=self.cfg.access_token_ttl_seconds,
                refresh_ttl=self.cfg.refresh_token_ttl_seconds,
            )
            if ex_status == "replay" and ex_data:
                self.rt.audit.log(
                    "auth_code_replay_detected",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    subject=ex_data.get("subject"),
                    reason="concurrent_auth_code_replay_family_revoked",
                    extra={
                        "token_family_id": ex_data.get("token_family_id"),
                        "revoked_tokens": ex_data.get("revoked_tokens", 0),
                    },
                )
                self._send_json(
                    400,
                    {"error": "invalid_grant", "error_description": "Authorization code replay detected; tokens revoked"},
                )
                return
            if ex_status != "ok" or not ex_data:
                self._send_json(400, {"error": "invalid_grant", "error_description": "Authorization code exchange failed"})
                return

            self.rt.audit.log(
                "token_issued",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client.client_id,
                subject=rec["subject"],
                token_id=ex_data["access_id"],
                scopes=[s for s in rec["scope"].split() if s],
                extra={"grant_type": "authorization_code", "token_family_id": ex_data["family_id"]},
            )
            self._send_json(
                200,
                {
                    "access_token": ex_data["access_token"],
                    "token_type": "Bearer",
                    "expires_in": self.cfg.access_token_ttl_seconds,
                    "refresh_token": ex_data["refresh_token"],
                    "scope": rec["scope"],
                    "resource": rec["resource"],
                },
            )
            return

        if grant_type == "refresh_token":
            rt_val = form.get("refresh_token", "")
            if not rt_val:
                self._send_json(400, {"error": "invalid_request", "error_description": "Missing refresh_token"})
                return

            req_res_norm: Optional[str] = None
            if form.get("resource"):
                ok_res, res_err, norm_res = validate_resource_uri(form["resource"], allow_http_loopback=True)
                if not ok_res:
                    self._send_json(400, {"error": "invalid_target", "error_description": res_err})
                    return
                req_res_norm = norm_res

            req_scopes = [s for s in form["scope"].split() if s] if "scope" in form else None

            status, data = self.rt.store.rotate_refresh_token(
                refresh_token=rt_val,
                client_id=client.client_id,
                requested_resource=req_res_norm,
                requested_scopes=req_scopes,
                access_ttl=self.cfg.access_token_ttl_seconds,
                refresh_ttl=self.cfg.refresh_token_ttl_seconds,
            )
            if status == "replay" and data:
                self.rt.audit.log(
                    "refresh_token_reuse_detected",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    subject=data.get("subject"),
                    reason="refresh_token_reused_family_revoked",
                    extra={"token_family_id": data.get("family_id"), "revoked_tokens": data.get("revoked_count", 0)},
                )
                self._send_json(
                    400,
                    {"error": "invalid_grant", "error_description": "Refresh token reuse detected; token family revoked"},
                )
                return

            if status != "ok" or not data:
                err_code = "invalid_scope" if status == "invalid_scope" else "invalid_grant"
                if status == "resource_mismatch":
                    err_code = "invalid_target"
                self.rt.audit.log(
                    "token_refresh",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    client_id=client.client_id,
                    reason=status,
                )
                self._send_json(400, {"error": err_code, "error_description": f"Refresh failed: {status}"})
                return

            self.rt.audit.log(
                "token_refreshed",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client.client_id,
                subject=data["subject"],
                token_id=data["token_id"],
                scopes=[s for s in data["scope"].split() if s],
                extra={"grant_type": "refresh_token", "token_family_id": data["family_id"]},
            )
            self._send_json(
                200,
                {
                    "access_token": data["access_token"],
                    "token_type": "Bearer",
                    "expires_in": self.cfg.access_token_ttl_seconds,
                    "refresh_token": data["refresh_token"],
                    "scope": data["scope"],
                    "resource": data["resource"],
                },
            )
            return

        self._send_json(400, {"error": "unsupported_grant_type"})

    # ---- RFC 7009 Token Revocation ----

    def _handle_revoke(self, req_id: str) -> None:
        assert self.rt.store is not None
        if not self._check_ip_rate_limit(req_id, "/oauth/revoke"):
            return
        try:
            raw = self._read_body_bounded()
        except _PayloadTooLarge:
            self._send_json(413, {"error": "payload_too_large"})
            return
        except _BadFraming as exc:
            self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            return

        form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", errors="replace")).items() if v}
        token = form.get("token", "")
        basic_cid, basic_secret = self._extract_basic_client()
        client_id = basic_cid or form.get("client_id")
        client_secret = basic_secret or form.get("client_secret")

        if client_id:
            client = self.rt.store.get_client(client_id)
            if not client or not self.rt.store.verify_client_secret(client, client_secret):
                self._send_json(401, {"error": "invalid_client"})
                return

        if token:
            revoked, family_id = self.rt.store.revoke_token(token, client_id=client_id)
            self.rt.audit.log(
                "token_revoked",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                token_id=token_fingerprint(token),
                extra={"revoked": revoked, "token_family_id": family_id},
            )
        self._send_json(200, {"revoked": True})

    # ---- MCP Reverse Proxy Endpoint ----

    def _handle_mcp(self, req_id: str, query_str: str) -> None:
        if not self._check_ip_rate_limit(req_id, self.cfg.mcp_path):
            return

        # OAuth 2.1 §5.1.2: MUST reject Bearer access_token in URI query string
        if query_str:
            q_params = parse_qs(query_str, keep_blank_values=True)
            if any(k.lower() == "access_token" for k in q_params):
                self.rt.audit.log(
                    "mcp_auth",
                    outcome="deny",
                    request_id=req_id,
                    client_ip=self._client_ip(),
                    method=self.command,
                    path=self.cfg.mcp_path,
                    reason="query_string_access_token_forbidden",
                )
                self._send_json(
                    400,
                    {
                        "error": "invalid_request",
                        "error_description": "OAuth 2.1 forbids passing access_token in URI query string; use Authorization: Bearer header",
                    },
                )
                return

        try:
            body = self._read_body_bounded() if self.command == "POST" else b""
        except _PayloadTooLarge as exc:
            self.rt.audit.log(
                "mcp_request",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=self.cfg.mcp_path,
                reason=f"payload_too_large:{exc}",
            )
            self._send_json(413, {"error": "payload_too_large", "error_description": str(exc)})
            return
        except _BadFraming as exc:
            self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            return

        token = self._extract_bearer()
        if not token:
            www = build_www_authenticate(self.cfg.resource_metadata_url)
            self.rt.audit.log(
                "mcp_auth",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                method=self.command,
                path=self.cfg.mcp_path,
                reason="missing_bearer_token",
            )
            self._send_json(
                401,
                {"error": "unauthorized", "error_description": "Bearer token required"},
                extra_headers=[("WWW-Authenticate", www)],
            )
            return

        subject = ""
        client_id = ""
        scopes: List[str] = []
        tok_id = token_fingerprint(token)
        reason = "invalid_token"

        if self.cfg.mode == "local_as":
            assert self.rt.store is not None
            rec, reason = self.rt.store.verify_access_token(token, self.cfg.resource_id)
            if rec is not None:
                subject = rec.subject
                client_id = rec.client_id
                scopes = rec.scopes
                tok_id = rec.token_id
        else:
            assert self.rt.external_verifier is not None
            vt, reason = self.rt.external_verifier.verify(token)
            if vt is not None:
                subject = vt.subject
                client_id = vt.client_id
                scopes = vt.scopes
                tok_id = vt.token_id

        if reason != "ok":
            www = build_www_authenticate(
                self.cfg.resource_metadata_url,
                error="invalid_token",
                error_description=f"Token rejected ({reason})",
            )
            self.rt.audit.log(
                "mcp_auth",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                token_id=tok_id,
                method=self.command,
                path=self.cfg.mcp_path,
                reason=reason,
            )
            self._send_json(
                401,
                {"error": "invalid_token", "error_description": f"Token rejected ({reason})"},
                extra_headers=[("WWW-Authenticate", www)],
            )
            return

        c_allowed, c_retry = self.rt.client_limiter.allow(client_id)
        if not c_allowed:
            self.rt.audit.log(
                "rate_limit_exceeded",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                subject=subject,
                token_id=tok_id,
                reason="per_client_limit",
            )
            self._send_json(
                429,
                {"error": "too_many_requests", "error_description": "Client rate limit exceeded"},
                extra_headers=[("Retry-After", str(c_retry))],
            )
            return

        if self.command == "POST":
            decision = self.rt.policy.authorize_jsonrpc_body(body, scopes)
        else:
            decision = self.rt.policy.authorize_sse(scopes)

        if not decision.allowed:
            extra_hdrs: List[Tuple[str, str]] = []
            if decision.status_code == 403 and decision.error == "insufficient_scope":
                www = build_www_authenticate(
                    self.cfg.resource_metadata_url,
                    error="insufficient_scope",
                    error_description=decision.error_description,
                    scope=" ".join(decision.required_scopes),
                )
                extra_hdrs.append(("WWW-Authenticate", www))
            self.rt.audit.log(
                "mcp_policy_deny",
                outcome="deny",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                subject=subject,
                token_id=tok_id,
                method=self.command,
                path=self.cfg.mcp_path,
                mcp_method=",".join(decision.mcp_methods) if decision.mcp_methods else None,
                tool_name=",".join(decision.tools_called) if decision.tools_called else None,
                scopes=scopes,
                reason=f"{decision.error}:{decision.error_description}",
            )
            self._send_json(
                decision.status_code,
                {
                    "error": decision.error,
                    "error_description": decision.error_description,
                    "required_scopes": decision.required_scopes,
                },
                extra_headers=extra_hdrs,
            )
            return

        # Per-tool rate limits (e.g. tighter limits for destructive/expensive tools)
        for tname in decision.tools_called:
            t_lim = self.rt.tool_limiters.get(tname)
            if t_lim is not None:
                t_ok, t_retry = t_lim.allow(f"{client_id}:{tname}")
                if not t_ok:
                    self.rt.audit.log(
                        "rate_limit_exceeded",
                        outcome="deny",
                        request_id=req_id,
                        client_ip=self._client_ip(),
                        client_id=client_id,
                        subject=subject,
                        token_id=tok_id,
                        tool_name=tname,
                        reason="per_tool_limit",
                    )
                    self._send_json(
                        429,
                        {"error": "too_many_requests", "error_description": f"Rate limit exceeded for tool '{tname}'"},
                        extra_headers=[("Retry-After", str(t_retry))],
                    )
                    return

        incoming_hdrs = {k: v for k, v in self.headers.items()}
        identity_hdrs = {
            "X-MCP-Subject": subject,
            "X-MCP-Client-ID": client_id,
            "X-MCP-Scopes": " ".join(scopes),
            "X-Request-ID": req_id,
        }
        try:
            up_status, up_headers, up_body, sse_iter = self.rt.upstream.forward_or_stream(
                method=self.command,
                query_string=query_str,
                incoming_headers=incoming_hdrs,
                body=body,
                identity_headers=identity_hdrs,
            )
        except UpstreamProxyError as exc:
            self.rt.audit.log(
                "mcp_upstream_error",
                outcome="error",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                subject=subject,
                token_id=tok_id,
                method=self.command,
                path=self.cfg.mcp_path,
                reason=exc.message,
            )
            self._send_json(exc.status_code, {"error": "bad_gateway", "error_description": "Upstream MCP error"})
            return

        content_type = "application/json; charset=utf-8"
        for k, v in up_headers:
            if k.lower() == "content-type":
                content_type = v
                break

        # True streaming SSE passthrough with inline event filtering & poisoning/rug-pull checks
        if sse_iter is not None:
            self.send_response(up_status)
            self.send_header("Content-Type", content_type)
            self.send_header("Connection", "close")
            self.close_connection = True
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            for k, v in up_headers:
                if k.lower() not in ("content-type", "content-length", "connection"):
                    self.send_header(k, v)
            self.send_header("X-Request-ID", req_id)
            self.end_headers()

            stream_alerts: List[ToolSecurityAlert] = []
            try:
                for raw_event in sse_iter:
                    if decision.list_request_map:
                        ev_text = raw_event.decode("utf-8", errors="replace")
                        filtered_ev = self.rt.policy.filter_sse_event(
                            ev_text,
                            scopes,
                            decision.list_request_map,
                            stream_alerts,
                        )
                        self.wfile.write(filtered_ev.encode("utf-8"))
                    else:
                        self.wfile.write(raw_event)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            if stream_alerts:
                self._log_tool_alerts(
                    stream_alerts,
                    req_id=req_id,
                    client_id=client_id,
                    subject=subject,
                    token_id=tok_id,
                )
            self.rt.audit.log(
                "mcp_request",
                outcome="allow",
                request_id=req_id,
                client_ip=self._client_ip(),
                client_id=client_id,
                subject=subject,
                token_id=tok_id,
                method=self.command,
                path=self.cfg.mcp_path,
                mcp_method=",".join(decision.mcp_methods) if decision.mcp_methods else None,
                tool_name=",".join(decision.tools_called) if decision.tools_called else None,
                scopes=scopes,
                extra={"upstream_status": up_status, "streaming_sse": True},
            )
            return

        assert up_body is not None
        if decision.list_request_map and up_status == 200:
            up_body, alerts = self.rt.policy.filter_response_body_with_alerts(
                content_type,
                up_body,
                scopes,
                decision.list_request_map,
            )
            if alerts:
                self._log_tool_alerts(
                    alerts,
                    req_id=req_id,
                    client_id=client_id,
                    subject=subject,
                    token_id=tok_id,
                )

        self.rt.audit.log(
            "mcp_request",
            outcome="allow",
            request_id=req_id,
            client_ip=self._client_ip(),
            client_id=client_id,
            subject=subject,
            token_id=tok_id,
            method=self.command,
            path=self.cfg.mcp_path,
            mcp_method=",".join(decision.mcp_methods) if decision.mcp_methods else None,
            tool_name=",".join(decision.tools_called) if decision.tools_called else None,
            scopes=scopes,
            extra={"upstream_status": up_status},
        )
        self._send_bytes(
            up_status,
            up_body,
            content_type=content_type,
            extra_headers=up_headers + [("X-Request-ID", req_id)],
        )


class MCPAuthProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, cfg: ProxyConfig, audit_logger: Optional[AuditLogger] = None) -> None:
        self.runtime = MCPAuthProxyRuntime(cfg, audit_logger=audit_logger)
        super().__init__((cfg.listen_host, cfg.listen_port), _MCPProxyHandler)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.runtime.close()
