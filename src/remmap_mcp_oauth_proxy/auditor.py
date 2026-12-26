"""MCP OAuth 2.1 live compliance & security auditor (SSRF-guarded, pure stdlib)."""

from __future__ import annotations

import http.client
import json
import re
import ssl
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .security import is_loopback_host, validate_url_ssrf


@dataclass
class AuditFinding:
    rule_id: str
    severity: str  # PASS, INFO, LOW, MEDIUM, HIGH, CRITICAL
    status: str  # pass | fail | warn
    title: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "status": self.status,
            "title": self.title,
            "detail": self.detail,
        }


def _safe_request(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 10.0,
    allow_loopback: bool = False,
) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
    ok, reason, _ = validate_url_ssrf(
        url,
        allow_loopback=allow_loopback,
        allow_private=False,
        allow_http=allow_loopback,
        resolve_dns=True,
    )
    if not ok:
        return None, {}, b"", f"SSRF guard blocked URL '{url}': {reason}"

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
        req_hdrs = {"User-Agent": "remmap-mcp-oauth-proxy-auditor/0.1.0", "Accept": "application/json"}
        if headers:
            req_hdrs.update(headers)
        if body is not None:
            req_hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=req_hdrs)
        resp = conn.getresponse()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        data = resp.read(262_144)
        return resp.status, resp_hdrs, data, None
    except Exception as exc:
        return None, {}, b"", str(exc)
    finally:
        conn.close()


_RESOURCE_META_RE = re.compile(r'resource_metadata\s*=\s*"([^"]+)"', re.IGNORECASE)


def audit_mcp_server(
    url: str,
    *,
    allow_loopback: bool = False,
    timeout: float = 10.0,
    active_dcr_probe: bool = False,
) -> Dict[str, Any]:
    """Run MCP OAuth 2.1 security & compliance checks against a target MCP endpoint URL."""
    findings: List[AuditFinding] = []

    ok, reason, _ = validate_url_ssrf(
        url,
        allow_loopback=allow_loopback,
        allow_private=False,
        allow_http=allow_loopback,
        resolve_dns=True,
    )
    if not ok:
        findings.append(
            AuditFinding(
                "AUD000",
                "CRITICAL",
                "fail",
                "Target URL blocked by SSRF guard",
                reason,
            )
        )
        return {"target": url, "findings": [f.to_dict() for f in findings], "summary": _summarize(findings)}

    parsed = urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # AUD001: HTTPS transport
    if parsed.scheme.lower() == "https":
        findings.append(AuditFinding("AUD001", "PASS", "pass", "HTTPS transport", "Endpoint uses HTTPS."))
    elif is_loopback_host(parsed.hostname):
        findings.append(
            AuditFinding("AUD001", "INFO", "warn", "Loopback HTTP transport", "Plain HTTP on loopback (dev/test only).")
        )
    else:
        findings.append(
            AuditFinding("AUD001", "CRITICAL", "fail", "Plain HTTP transport", "MCP endpoint must use HTTPS.")
        )

    # AUD002 & AUD003: Unauthenticated MCP POST -> must return 401 + WWW-Authenticate resource_metadata
    probe_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
    st, hdrs, _, err = _safe_request(
        url,
        method="POST",
        headers={"Content-Type": "application/json"},
        body=probe_body,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    resource_metadata_url: Optional[str] = None
    if err:
        findings.append(AuditFinding("AUD002", "HIGH", "fail", "Unauthenticated MCP probe failed", err))
    elif st == 401:
        findings.append(
            AuditFinding("AUD002", "PASS", "pass", "Unauthenticated access blocked", "POST without token returned 401.")
        )
        www = hdrs.get("www-authenticate", "")
        m = _RESOURCE_META_RE.search(www)
        if www.lower().startswith("bearer") and m:
            resource_metadata_url = m.group(1)
            findings.append(
                AuditFinding(
                    "AUD003",
                    "PASS",
                    "pass",
                    "RFC 9728 WWW-Authenticate header present",
                    f"Advertises resource_metadata={resource_metadata_url}",
                )
            )
        else:
            findings.append(
                AuditFinding(
                    "AUD003",
                    "HIGH",
                    "fail",
                    "Missing RFC 9728 WWW-Authenticate resource_metadata",
                    f"401 response WWW-Authenticate header was: {www or '<missing>'}",
                )
            )
        # AUD006: Security headers check
        missing_sec = []
        if "no-store" not in hdrs.get("cache-control", "").lower():
            missing_sec.append("Cache-Control: no-store")
        if hdrs.get("x-content-type-options", "").lower() != "nosniff":
            missing_sec.append("X-Content-Type-Options: nosniff")
        if not hdrs.get("x-frame-options"):
            missing_sec.append("X-Frame-Options")
        if missing_sec:
            findings.append(
                AuditFinding(
                    "AUD006",
                    "MEDIUM",
                    "warn",
                    "Missing recommended security headers",
                    "Missing: " + ", ".join(missing_sec),
                )
            )
        else:
            findings.append(
                AuditFinding("AUD006", "PASS", "pass", "Security headers present", "Cache-Control, nosniff, X-Frame-Options set.")
            )
    else:
        findings.append(
            AuditFinding(
                "AUD002",
                "CRITICAL",
                "fail",
                "Unauthenticated MCP request not rejected with 401",
                f"Expected 401, got HTTP {st}.",
            )
        )

    # AUD004: Protected Resource Metadata (RFC 9728)
    prm_url = resource_metadata_url or f"{origin}/.well-known/oauth-protected-resource"
    prm_st, _, prm_body, prm_err = _safe_request(prm_url, timeout=timeout, allow_loopback=allow_loopback)
    auth_servers: List[str] = []
    if prm_err or prm_st != 200:
        findings.append(
            AuditFinding(
                "AUD004",
                "HIGH",
                "fail",
                "RFC 9728 Protected Resource Metadata unavailable",
                prm_err or f"HTTP {prm_st} from {prm_url}",
            )
        )
    else:
        try:
            prm = json.loads(prm_body.decode("utf-8"))
            if isinstance(prm, dict) and prm.get("resource") and isinstance(prm.get("authorization_servers"), list):
                auth_servers = [str(a) for a in prm["authorization_servers"] if isinstance(a, str)]
                findings.append(
                    AuditFinding(
                        "AUD004",
                        "PASS",
                        "pass",
                        "RFC 9728 Protected Resource Metadata valid",
                        f"resource={prm['resource']}, authorization_servers={len(auth_servers)}",
                    )
                )
            else:
                findings.append(
                    AuditFinding(
                        "AUD004",
                        "HIGH",
                        "fail",
                        "RFC 9728 metadata missing required fields",
                        "Expected JSON with 'resource' and 'authorization_servers'.",
                    )
                )
        except Exception as exc:
            findings.append(
                AuditFinding("AUD004", "HIGH", "fail", "Invalid JSON in Protected Resource Metadata", str(exc))
            )

    # AUD005: Authorization Server Metadata (RFC 8414) + PKCE S256 check
    dcr_endpoint: Optional[str] = None
    as_origin = auth_servers[0].rstrip("/") if auth_servers else origin
    asm_url = f"{as_origin}/.well-known/oauth-authorization-server"
    asm_st, _, asm_body, asm_err = _safe_request(asm_url, timeout=timeout, allow_loopback=allow_loopback)
    if asm_err or asm_st != 200:
        findings.append(
            AuditFinding(
                "AUD005",
                "MEDIUM",
                "warn",
                "RFC 8414 Authorization Server Metadata unavailable",
                asm_err or f"HTTP {asm_st} from {asm_url}",
            )
        )
    else:
        try:
            asm = json.loads(asm_body.decode("utf-8"))
            pkce_methods = asm.get("code_challenge_methods_supported") or []
            dcr_endpoint = asm.get("registration_endpoint")
            if "S256" in pkce_methods and "plain" not in pkce_methods:
                findings.append(
                    AuditFinding(
                        "AUD005",
                        "PASS",
                        "pass",
                        "OAuth 2.1 PKCE S256 enforced in AS metadata",
                        f"code_challenge_methods_supported={pkce_methods}",
                    )
                )
            elif "plain" in pkce_methods:
                findings.append(
                    AuditFinding(
                        "AUD005",
                        "HIGH",
                        "fail",
                        "Insecure PKCE 'plain' method advertised",
                        f"code_challenge_methods_supported={pkce_methods}",
                    )
                )
            else:
                findings.append(
                    AuditFinding(
                        "AUD005",
                        "HIGH",
                        "fail",
                        "PKCE S256 not advertised in AS metadata",
                        f"code_challenge_methods_supported={pkce_methods}",
                    )
                )
        except Exception as exc:
            findings.append(AuditFinding("AUD005", "HIGH", "fail", "Invalid AS metadata JSON", str(exc)))

    # AUD007: Forged Bearer token rejected
    forged_st, _, _, forged_err = _safe_request(
        url,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."},
        body=probe_body,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    if forged_err:
        findings.append(AuditFinding("AUD007", "MEDIUM", "warn", "Forged token probe failed", forged_err))
    elif forged_st == 401:
        findings.append(
            AuditFinding("AUD007", "PASS", "pass", "Forged alg:none Bearer token rejected", "Returned HTTP 401.")
        )
    else:
        findings.append(
            AuditFinding(
                "AUD007",
                "CRITICAL",
                "fail",
                "Forged alg:none Bearer token was NOT rejected with 401",
                f"Got HTTP {forged_st}.",
            )
        )

    # AUD008: Optional active DCR redirect_uri validation probe
    if active_dcr_probe and dcr_endpoint:
        bad_dcr = json.dumps(
            {"client_name": "remmap-audit-probe", "redirect_uris": ["javascript:alert(1)"]}
        ).encode("utf-8")
        d_st, _, _, d_err = _safe_request(
            dcr_endpoint,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=bad_dcr,
            timeout=timeout,
            allow_loopback=allow_loopback,
        )
        if d_err:
            findings.append(AuditFinding("AUD008", "INFO", "warn", "Active DCR probe error", d_err))
        elif d_st in (400, 401, 403):
            findings.append(
                AuditFinding("AUD008", "PASS", "pass", "DCR rejects javascript: redirect_uri", f"Returned HTTP {d_st}.")
            )
        else:
            findings.append(
                AuditFinding(
                    "AUD008",
                    "CRITICAL",
                    "fail",
                    "DCR accepted or mishandled javascript: redirect_uri",
                    f"Got HTTP {d_st} from {dcr_endpoint}.",
                )
            )

    return {
        "target": url,
        "findings": [f.to_dict() for f in findings],
        "summary": _summarize(findings),
    }


def _summarize(findings: List[AuditFinding]) -> Dict[str, int]:
    return {
        "total": len(findings),
        "pass": sum(1 for f in findings if f.status == "pass"),
        "warn": sum(1 for f in findings if f.status == "warn"),
        "fail": sum(1 for f in findings if f.status == "fail"),
    }
