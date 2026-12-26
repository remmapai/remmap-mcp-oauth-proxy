"""Hardened reverse proxy to the upstream MCP server with SSRF guard and header sanitization."""

from __future__ import annotations

import http.client
import ssl
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import ProxyConfig
from .security import validate_url_ssrf

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}

_STRIPPED_CLIENT_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "forwarded",
    "x-real-ip",
    "content-length",
}


class UpstreamProxyError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class UpstreamProxy:
    """Forwards verified MCP requests to the configured upstream server safely."""

    def __init__(self, cfg: ProxyConfig) -> None:
        self.cfg = cfg
        ok, reason, _ = validate_url_ssrf(
            cfg.upstream_url,
            allow_loopback=cfg.allow_loopback_upstream,
            allow_private=cfg.allow_private_upstream,
            allow_http=cfg.allow_loopback_upstream or cfg.allow_private_upstream,
            resolve_dns=True,
        )
        if not ok:
            raise ValueError(f"Unsafe upstream_url '{cfg.upstream_url}': {reason}")

        parsed = urlsplit(cfg.upstream_url)
        self._scheme = parsed.scheme.lower()
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._base_path = parsed.path or "/"
        self._netloc = parsed.netloc
        self._max_response_bytes = max(cfg.max_body_bytes * 4, 4 * 1024 * 1024)

    def sanitize_request_headers(
        self,
        incoming_headers: Dict[str, str],
        identity_headers: Dict[str, str],
    ) -> Dict[str, str]:
        """Strip untrusted client headers (Authorization, X-Forwarded-*, X-MCP-*, hop-by-hop) and inject verified ones."""
        dynamic_hop = set(_HOP_BY_HOP_HEADERS)
        conn_val = ""
        for k, v in incoming_headers.items():
            if k.lower() == "connection":
                conn_val = v
                break
        if conn_val:
            for part in conn_val.split(","):
                tok = part.strip().lower()
                if tok:
                    dynamic_hop.add(tok)

        cleaned: Dict[str, str] = {}
        for k, v in incoming_headers.items():
            kl = k.lower()
            if kl in dynamic_hop or kl in _STRIPPED_CLIENT_HEADERS:
                continue
            if kl.startswith("x-forwarded-") or kl.startswith("x-mcp-"):
                continue
            # Strip CR/LF to prevent header injection
            safe_v = v.replace("\r", "").replace("\n", "")
            cleaned[k] = safe_v

        cleaned["Host"] = self._netloc
        for k, v in identity_headers.items():
            cleaned[k] = v.replace("\r", "").replace("\n", "")
        return cleaned

    def forward(
        self,
        *,
        method: str,
        query_string: str,
        incoming_headers: Dict[str, str],
        body: bytes,
        identity_headers: Dict[str, str],
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """Forward request to upstream without following redirects."""
        # Re-validate upstream URL against DNS rebinding on each request when non-IP
        ok, reason, _ = validate_url_ssrf(
            self.cfg.upstream_url,
            allow_loopback=self.cfg.allow_loopback_upstream,
            allow_private=self.cfg.allow_private_upstream,
            allow_http=self.cfg.allow_loopback_upstream or self.cfg.allow_private_upstream,
            resolve_dns=True,
        )
        if not ok:
            raise UpstreamProxyError(502, f"Upstream SSRF check failed: {reason}")

        target_path = self._base_path
        if query_string:
            target_path = f"{target_path}?{query_string}"

        out_headers = self.sanitize_request_headers(incoming_headers, identity_headers)
        if body:
            out_headers["Content-Length"] = str(len(body))

        conn: http.client.HTTPConnection
        if self._scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self.cfg.upstream_timeout_seconds,
                context=ctx,
            )
        else:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=self.cfg.upstream_timeout_seconds,
            )

        try:
            conn.request(method, target_path, body=body if body else None, headers=out_headers)
            resp = conn.getresponse()

            # Block upstream redirects to prevent redirect-based SSRF / token leakage
            if 300 <= resp.status < 400:
                loc = resp.getheader("Location") or ""
                raise UpstreamProxyError(502, f"Upstream redirect blocked by SSRF guard (status {resp.status}, location={loc[:80]})")

            data = resp.read(self._max_response_bytes + 1)
            if len(data) > self._max_response_bytes:
                raise UpstreamProxyError(502, "Upstream response exceeded maximum allowed size")

            resp_headers: List[Tuple[str, str]] = []
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in _HOP_BY_HOP_HEADERS or kl in ("content-length", "server", "date"):
                    continue
                resp_headers.append((k, v))
            return resp.status, resp_headers, data
        except UpstreamProxyError:
            raise
        except Exception as exc:
            raise UpstreamProxyError(502, f"Upstream connection failed: {exc}") from exc
        finally:
            conn.close()
