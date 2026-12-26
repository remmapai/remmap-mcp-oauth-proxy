"""MCP OAuth 2.1 live compliance & security auditor (pinned-IP SSRF-guarded, SARIF 2.1.0, pure stdlib)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import __version__
from .security import create_pinned_connection, is_loopback_host, validate_url_ssrf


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
    ok, reason, resolved_ips = validate_url_ssrf(
        url,
        allow_loopback=allow_loopback,
        allow_private=False,
        allow_http=allow_loopback,
        resolve_dns=True,
    )
    if not ok or not resolved_ips:
        return None, {}, b"", f"SSRF guard blocked URL '{url}': {reason}"

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn = create_pinned_connection(
        scheme,
        host,
        port,
        pinned_ip=resolved_ips[0],
        timeout=timeout,
    )
    try:
        req_hdrs = {
            "Host": parsed.netloc,
            "User-Agent": f"remmap-mcp-oauth-proxy-auditor/{__version__}",
            "Accept": "application/json",
        }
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
    """Run 14 MCP OAuth 2.1 security & compliance checks (AUD001-AUD014) against a target MCP endpoint URL."""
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

    # AUD002 & AUD003 & AUD006 & AUD012: Unauthenticated MCP POST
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
            # AUD011: resource_metadata URL HTTPS enforcement
            rm_parsed = urlsplit(resource_metadata_url)
            if rm_parsed.scheme.lower() == "https" or is_loopback_host(rm_parsed.hostname):
                findings.append(
                    AuditFinding(
                        "AUD011",
                        "PASS",
                        "pass",
                        "resource_metadata URL transport valid",
                        f"Uses {rm_parsed.scheme}://{rm_parsed.netloc}.",
                    )
                )
            else:
                findings.append(
                    AuditFinding(
                        "AUD011",
                        "HIGH",
                        "fail",
                        "resource_metadata URL uses plain HTTP on non-loopback host",
                        f"Advertised {resource_metadata_url}",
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
        if not hdrs.get("content-security-policy"):
            missing_sec.append("Content-Security-Policy")
        if not hdrs.get("referrer-policy"):
            missing_sec.append("Referrer-Policy")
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
                AuditFinding(
                    "AUD006",
                    "PASS",
                    "pass",
                    "Security headers present",
                    "Cache-Control, nosniff, X-Frame-Options, CSP, and Referrer-Policy set.",
                )
            )
        # AUD012: CORS wildcard check
        acao = hdrs.get("access-control-allow-origin", "").strip()
        if acao == "*":
            findings.append(
                AuditFinding(
                    "AUD012",
                    "HIGH",
                    "fail",
                    "Wildcard CORS (Access-Control-Allow-Origin: *) on MCP endpoint",
                    "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                )
            )
        else:
            findings.append(
                AuditFinding(
                    "AUD012",
                    "PASS",
                    "pass",
                    "No wildcard CORS on MCP endpoint",
                    f"Access-Control-Allow-Origin={acao or '<absent>'}.",
                )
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

    # AUD005 & AUD013: Authorization Server Metadata (RFC 8414) + PKCE S256 + OAuth 2.1 grants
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

            # AUD013: Legacy OAuth 2.0 grants/response types removed in OAuth 2.1
            resp_types = set(asm.get("response_types_supported") or [])
            grant_types = set(asm.get("grant_types_supported") or [])
            legacy_issues = []
            if "token" in resp_types:
                legacy_issues.append("implicit response_type 'token'")
            if "password" in grant_types:
                legacy_issues.append("ROPC grant_type 'password'")
            if legacy_issues:
                findings.append(
                    AuditFinding(
                        "AUD013",
                        "HIGH",
                        "fail",
                        "Deprecated OAuth 2.0 flows advertised (prohibited in OAuth 2.1)",
                        "Found: " + ", ".join(legacy_issues),
                    )
                )
            else:
                findings.append(
                    AuditFinding(
                        "AUD013",
                        "PASS",
                        "pass",
                        "OAuth 2.1 grant/response types clean",
                        f"response_types={sorted(resp_types)}, grant_types={sorted(grant_types)}",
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

    # AUD009: Origin DNS-rebinding rejection probe
    orig_st, _, _, orig_err = _safe_request(
        url,
        method="POST",
        headers={"Content-Type": "application/json", "Origin": "https://evil-dns-rebind.example"},
        body=probe_body,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    if orig_err:
        findings.append(AuditFinding("AUD009", "MEDIUM", "warn", "Origin DNS-rebinding probe failed", orig_err))
    elif orig_st == 403:
        findings.append(
            AuditFinding(
                "AUD009",
                "PASS",
                "pass",
                "Untrusted Origin header rejected (DNS-rebinding protection)",
                "Returned HTTP 403 for Origin: https://evil-dns-rebind.example.",
            )
        )
    else:
        findings.append(
            AuditFinding(
                "AUD009",
                "HIGH",
                "fail",
                "Untrusted Origin header not rejected with 403 (DNS-rebinding risk)",
                f"Expected HTTP 403 for untrusted Origin, got HTTP {orig_st}.",
            )
        )

    # AUD014: Origin: null rejection probe
    null_st, _, _, null_err = _safe_request(
        url,
        method="POST",
        headers={"Content-Type": "application/json", "Origin": "null"},
        body=probe_body,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    if null_err:
        findings.append(AuditFinding("AUD014", "LOW", "warn", "Origin: null probe failed", null_err))
    elif null_st == 403:
        findings.append(
            AuditFinding("AUD014", "PASS", "pass", "Origin: null rejected", "Returned HTTP 403 for Origin: null.")
        )
    else:
        findings.append(
            AuditFinding(
                "AUD014",
                "MEDIUM",
                "warn",
                "Origin: null not rejected with 403",
                f"Expected HTTP 403 for Origin: null, got HTTP {null_st}.",
            )
        )

    # AUD010: OAuth 2.1 §5.1.2 Bearer token in query string rejection probe
    sep = "&" if "?" in url else "?"
    q_url = f"{url}{sep}access_token=remmap_audit_probe_token"
    q_st, _, _, q_err = _safe_request(
        q_url,
        method="POST",
        headers={"Content-Type": "application/json"},
        body=probe_body,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    if q_err:
        findings.append(AuditFinding("AUD010", "MEDIUM", "warn", "Query-string token probe failed", q_err))
    elif q_st == 400:
        findings.append(
            AuditFinding(
                "AUD010",
                "PASS",
                "pass",
                "Query-string access_token rejected (OAuth 2.1 §5.1.2)",
                "Returned HTTP 400 invalid_request.",
            )
        )
    elif q_st == 401:
        findings.append(
            AuditFinding(
                "AUD010",
                "LOW",
                "warn",
                "Query-string access_token returned 401 instead of explicit 400",
                "Prefer rejecting ?access_token= with HTTP 400 before auth to prevent upstream log leakage.",
            )
        )
    else:
        findings.append(
            AuditFinding(
                "AUD010",
                "CRITICAL",
                "fail",
                "Query-string access_token not rejected",
                f"Got HTTP {q_st}.",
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


def _sarif_level(severity: str) -> str:
    s = severity.upper()
    if s in ("CRITICAL", "HIGH"):
        return "error"
    if s == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_report(
    *,
    findings: List[Dict[str, str]],
    target_uri: str,
    mode: str = "audit",
) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 document for GitHub Code Scanning / SIEM ingestion."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        # For live audit reports, omit PASS entries from SARIF alerts
        if f.get("status") == "pass":
            continue
        rid = f["rule_id"]
        sev = f.get("severity", "MEDIUM")
        title = f.get("title") or f.get("message") or rid
        detail = f.get("detail") or f.get("remediation") or title
        msg = f"{title}: {detail}" if detail != title else title

        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "shortDescription": {"text": title},
                "fullDescription": {"text": detail},
                "defaultConfiguration": {"level": _sarif_level(sev)},
                "properties": {"security-severity": _security_severity_score(sev)},
            }

        results.append(
            {
                "ruleId": rid,
                "level": _sarif_level(sev),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": f"remmap-mcp-oauth-proxy ({mode})",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-mcp-oauth-proxy",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _security_severity_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "7.5",
        "MEDIUM": "5.0",
        "LOW": "2.5",
        "INFO": "1.0",
    }.get(severity.upper(), "4.0")
