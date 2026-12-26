"""Hardened reverse proxy to the upstream MCP server with pinned-IP SSRF guard, header sanitization, and streaming SSE."""

from __future__ import annotations

import http.client
import time
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import ProxyConfig
from .security import create_pinned_connection, validate_url_ssrf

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
    "client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-custom-ip-authorization",
    "content-length",
}


class UpstreamProxyError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class UpstreamProxy:
    """Forwards verified MCP requests to the configured upstream server safely with pinned-IP SSRF defense."""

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
            safe_v = v.replace("\r", "").replace("\n", "")
            cleaned[k] = safe_v

        cleaned["Host"] = self._netloc
        for k, v in identity_headers.items():
            cleaned[k] = v.replace("\r", "").replace("\n", "")
        return cleaned

    def _open_pinned_upstream(
        self,
        *,
        method: str,
        query_string: str,
        incoming_headers: Dict[str, str],
        body: bytes,
        identity_headers: Dict[str, str],
    ) -> Tuple[http.client.HTTPConnection, http.client.HTTPResponse, List[Tuple[str, str]]]:
        """Resolve DNS once, validate every IP against SSRF, and connect directly to the pinned IP."""
        ok, reason, resolved_ips = validate_url_ssrf(
            self.cfg.upstream_url,
            allow_loopback=self.cfg.allow_loopback_upstream,
            allow_private=self.cfg.allow_private_upstream,
            allow_http=self.cfg.allow_loopback_upstream or self.cfg.allow_private_upstream,
            resolve_dns=True,
        )
        if not ok or not resolved_ips:
            raise UpstreamProxyError(502, f"Upstream SSRF check failed: {reason}")

        target_path = self._base_path
        if query_string:
            target_path = f"{target_path}?{query_string}"

        out_headers = self.sanitize_request_headers(incoming_headers, identity_headers)
        if body:
            out_headers["Content-Length"] = str(len(body))

        conn = create_pinned_connection(
            self._scheme,
            self._host,
            self._port,
            pinned_ip=resolved_ips[0],
            timeout=self.cfg.upstream_timeout_seconds,
        )
        try:
            conn.request(method, target_path, body=body if body else None, headers=out_headers)
            resp = conn.getresponse()

            if 300 <= resp.status < 400:
                loc = resp.getheader("Location") or ""
                conn.close()
                raise UpstreamProxyError(
                    502,
                    f"Upstream redirect blocked by SSRF guard (status {resp.status}, location={loc[:80]})",
                )

            resp_headers: List[Tuple[str, str]] = []
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in _HOP_BY_HOP_HEADERS or kl in ("content-length", "server", "date"):
                    continue
                resp_headers.append((k, v))
            return conn, resp, resp_headers
        except UpstreamProxyError:
            raise
        except Exception as exc:
            conn.close()
            raise UpstreamProxyError(502, f"Upstream connection failed: {exc}") from exc

    def forward(
        self,
        *,
        method: str,
        query_string: str,
        incoming_headers: Dict[str, str],
        body: bytes,
        identity_headers: Dict[str, str],
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """Forward a buffered request to upstream without following redirects."""
        conn, resp, resp_headers = self._open_pinned_upstream(
            method=method,
            query_string=query_string,
            incoming_headers=incoming_headers,
            body=body,
            identity_headers=identity_headers,
        )
        try:
            data = resp.read(self._max_response_bytes + 1)
            if len(data) > self._max_response_bytes:
                raise UpstreamProxyError(502, "Upstream response exceeded maximum allowed size")
            return resp.status, resp_headers, data
        except UpstreamProxyError:
            raise
        except Exception as exc:
            raise UpstreamProxyError(502, f"Upstream read failed: {exc}") from exc
        finally:
            conn.close()

    def forward_or_stream(
        self,
        *,
        method: str,
        query_string: str,
        incoming_headers: Dict[str, str],
        body: bytes,
        identity_headers: Dict[str, str],
    ) -> Tuple[int, List[Tuple[str, str]], Optional[bytes], Optional[Iterator[bytes]]]:
        """Forward request to upstream; stream incrementally if upstream returns text/event-stream.

        Returns (status, headers, buffered_body, sse_event_iterator).
        Exactly one of buffered_body or sse_event_iterator is non-None.
        """
        conn, resp, resp_headers = self._open_pinned_upstream(
            method=method,
            query_string=query_string,
            incoming_headers=incoming_headers,
            body=body,
            identity_headers=identity_headers,
        )
        content_type = ""
        for k, v in resp_headers:
            if k.lower() == "content-type":
                content_type = v.lower()
                break

        if "text/event-stream" in content_type and resp.status == 200:
            max_duration = float(self.cfg.sse_max_duration_seconds)
            max_bytes = self._max_response_bytes

            def _sse_iter() -> Iterator[bytes]:
                deadline = time.monotonic() + max_duration
                total_bytes = 0
                event_buf: List[bytes] = []
                try:
                    while time.monotonic() < deadline and total_bytes < max_bytes:
                        line = resp.readline(65536)
                        if not line:
                            if event_buf:
                                yield b"".join(event_buf)
                            break
                        total_bytes += len(line)
                        event_buf.append(line)
                        if line in (b"\n", b"\r\n"):
                            yield b"".join(event_buf)
                            event_buf.clear()
                finally:
                    conn.close()

            return resp.status, resp_headers, None, _sse_iter()

        try:
            data = resp.read(self._max_response_bytes + 1)
            if len(data) > self._max_response_bytes:
                raise UpstreamProxyError(502, "Upstream response exceeded maximum allowed size")
            return resp.status, resp_headers, data, None
        except UpstreamProxyError:
            raise
        except Exception as exc:
            raise UpstreamProxyError(502, f"Upstream read failed: {exc}") from exc
        finally:
            conn.close()
