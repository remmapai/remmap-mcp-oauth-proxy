"""Configuration model, loader, starter generator, and 32-rule security posture checker."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .security import (
    b64url_decode,
    is_loopback_host,
    normalize_resource_uri,
    shannon_entropy,
    validate_redirect_uri,
    validate_resource_uri,
)

_WEAK_SECRET_FRAGMENTS = ("changeme", "password", "secret", "example", "test", "default", "123456")


@dataclass
class StaticClientConfig:
    client_id: str
    redirect_uris: List[str]
    client_secret_sha256: Optional[str] = None
    client_name: str = ""
    allowed_scopes: List[str] = field(default_factory=list)
    token_endpoint_auth_method: str = "none"


@dataclass
class DCRConfig:
    enabled: bool = True
    require_initial_access_token: bool = False
    initial_access_token_sha256: Optional[str] = None
    rate_limit_per_minute: float = 10.0
    rate_limit_burst: int = 5
    max_registered_clients: int = 100


@dataclass
class ExternalIdPConfig:
    authorization_servers: List[str] = field(default_factory=list)
    introspection_url: Optional[str] = None
    introspection_client_id: Optional[str] = None
    introspection_client_secret: Optional[str] = None
    introspection_cache_ttl_seconds: int = 30
    jwt_issuer: Optional[str] = None
    jwt_allowed_algs: List[str] = field(default_factory=lambda: ["RS256", "HS256"])
    jwt_hs256_secret: Optional[str] = None
    jwt_jwks_url: Optional[str] = None
    jwt_jwks: Optional[Dict[str, Any]] = None
    jwt_clock_skew_seconds: int = 30
    jwt_required_typ: Optional[str] = None
    jwt_allowed_azp: List[str] = field(default_factory=list)
    jwt_max_token_bytes: int = 16384
    allow_private_idp: bool = False


@dataclass
class PolicyConfig:
    strict_mode: bool = True
    require_scopes_for_sse: List[str] = field(default_factory=lambda: ["mcp:read"])
    method_scopes: Dict[str, List[str]] = field(
        default_factory=lambda: {
            "initialize": ["mcp:read"],
            "notifications/initialized": ["mcp:read"],
            "ping": ["mcp:read"],
            "tools/list": ["mcp:tools:list"],
            "tools/call": ["mcp:tools:call"],
            "resources/list": ["mcp:resources:list"],
            "resources/read": ["mcp:resources:read"],
            "prompts/list": ["mcp:prompts:list"],
            "prompts/get": ["mcp:prompts:get"],
        }
    )
    tool_scopes: Dict[str, List[str]] = field(default_factory=dict)
    default_tool_scopes: List[str] = field(default_factory=lambda: ["mcp:tools:call"])
    tool_deny_list: List[str] = field(default_factory=list)
    resource_prefix_scopes: Dict[str, List[str]] = field(default_factory=dict)
    prompt_scopes: Dict[str, List[str]] = field(default_factory=dict)
    filter_list_responses: bool = True
    max_batch_size: int = 50
    reject_duplicate_json_keys: bool = True
    tool_poisoning_mode: str = "audit"  # "off" | "audit" | "block"
    tool_rug_pull_mode: str = "audit"  # "off" | "audit" | "block"
    tool_rate_limits: Dict[str, Dict[str, Any]] = field(default_factory=dict)


@dataclass
class RateLimitConfig:
    per_ip_per_minute: float = 120.0
    per_ip_burst: int = 30
    per_client_per_minute: float = 240.0
    per_client_burst: int = 60


@dataclass
class ProxyConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 8443
    public_url: str = "https://mcp.example.com"
    mcp_path: str = "/mcp"
    resource_id: str = ""
    upstream_url: str = "http://127.0.0.1:9000/mcp"
    allow_loopback_upstream: bool = True
    allow_private_upstream: bool = False
    upstream_timeout_seconds: float = 30.0
    request_timeout_seconds: float = 15.0
    sse_max_duration_seconds: float = 300.0
    max_body_bytes: int = 1_048_576
    allowed_origins: List[str] = field(default_factory=list)
    enforce_origin_check: bool = True
    mode: str = "local_as"
    db_path: str = ":memory:"
    audit_log_path: Optional[str] = None
    scopes_supported: List[str] = field(
        default_factory=lambda: [
            "mcp:read",
            "mcp:tools:list",
            "mcp:tools:call",
            "mcp:resources:list",
            "mcp:resources:read",
            "mcp:prompts:list",
            "mcp:prompts:get",
        ]
    )
    require_resource_indicator: bool = True
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 86400
    auth_code_ttl_seconds: int = 120
    auto_approve_consent: bool = False
    allow_form_subject: Optional[bool] = None
    enable_par: bool = True
    default_subject: str = "user:local"
    consent_password_sha256: Optional[str] = None
    dcr: DCRConfig = field(default_factory=DCRConfig)
    static_clients: List[StaticClientConfig] = field(default_factory=list)
    external_idp: ExternalIdPConfig = field(default_factory=ExternalIdPConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)

    def __post_init__(self) -> None:
        self.public_url = self.public_url.rstrip("/")
        if not self.mcp_path.startswith("/"):
            self.mcp_path = "/" + self.mcp_path
        if not self.resource_id:
            self.resource_id = normalize_resource_uri(f"{self.public_url}{self.mcp_path}")
        else:
            self.resource_id = normalize_resource_uri(self.resource_id)

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.public_url}/.well-known/oauth-protected-resource"

    @property
    def authorization_server_metadata_url(self) -> str:
        return f"{self.public_url}/.well-known/oauth-authorization-server"


def config_from_dict(data: Dict[str, Any]) -> ProxyConfig:
    """Build a ProxyConfig from a raw JSON dict."""
    dcr_raw = data.get("dcr") or {}
    dcr = DCRConfig(
        enabled=bool(dcr_raw.get("enabled", True)),
        require_initial_access_token=bool(dcr_raw.get("require_initial_access_token", False)),
        initial_access_token_sha256=dcr_raw.get("initial_access_token_sha256"),
        rate_limit_per_minute=float(dcr_raw.get("rate_limit_per_minute", 10.0)),
        rate_limit_burst=int(dcr_raw.get("rate_limit_burst", 5)),
        max_registered_clients=int(dcr_raw.get("max_registered_clients", 100)),
    )

    static_clients: List[StaticClientConfig] = []
    for c in data.get("static_clients") or []:
        static_clients.append(
            StaticClientConfig(
                client_id=str(c["client_id"]),
                redirect_uris=list(c.get("redirect_uris") or []),
                client_secret_sha256=c.get("client_secret_sha256"),
                client_name=str(c.get("client_name", "")),
                allowed_scopes=list(c.get("allowed_scopes") or []),
                token_endpoint_auth_method=str(c.get("token_endpoint_auth_method", "none")),
            )
        )

    ext_raw = data.get("external_idp") or {}
    ext = ExternalIdPConfig(
        authorization_servers=list(ext_raw.get("authorization_servers") or []),
        introspection_url=ext_raw.get("introspection_url"),
        introspection_client_id=ext_raw.get("introspection_client_id"),
        introspection_client_secret=ext_raw.get("introspection_client_secret"),
        introspection_cache_ttl_seconds=int(ext_raw.get("introspection_cache_ttl_seconds", 30)),
        jwt_issuer=ext_raw.get("jwt_issuer"),
        jwt_allowed_algs=list(ext_raw.get("jwt_allowed_algs") or ["RS256", "HS256"]),
        jwt_hs256_secret=ext_raw.get("jwt_hs256_secret"),
        jwt_jwks_url=ext_raw.get("jwt_jwks_url"),
        jwt_jwks=ext_raw.get("jwt_jwks"),
        jwt_clock_skew_seconds=int(ext_raw.get("jwt_clock_skew_seconds", 30)),
        jwt_required_typ=ext_raw.get("jwt_required_typ"),
        jwt_allowed_azp=list(ext_raw.get("jwt_allowed_azp") or []),
        jwt_max_token_bytes=int(ext_raw.get("jwt_max_token_bytes", 16384)),
        allow_private_idp=bool(ext_raw.get("allow_private_idp", False)),
    )

    pol_raw = data.get("policy") or {}
    default_pol = PolicyConfig()
    pol = PolicyConfig(
        strict_mode=bool(pol_raw.get("strict_mode", default_pol.strict_mode)),
        require_scopes_for_sse=list(pol_raw.get("require_scopes_for_sse", default_pol.require_scopes_for_sse)),
        method_scopes=dict(pol_raw.get("method_scopes", default_pol.method_scopes)),
        tool_scopes=dict(pol_raw.get("tool_scopes", {})),
        default_tool_scopes=list(pol_raw.get("default_tool_scopes", default_pol.default_tool_scopes)),
        tool_deny_list=list(pol_raw.get("tool_deny_list", [])),
        resource_prefix_scopes=dict(pol_raw.get("resource_prefix_scopes", {})),
        prompt_scopes=dict(pol_raw.get("prompt_scopes", {})),
        filter_list_responses=bool(pol_raw.get("filter_list_responses", True)),
        max_batch_size=int(pol_raw.get("max_batch_size", default_pol.max_batch_size)),
        reject_duplicate_json_keys=bool(pol_raw.get("reject_duplicate_json_keys", True)),
        tool_poisoning_mode=str(pol_raw.get("tool_poisoning_mode", "audit")).lower(),
        tool_rug_pull_mode=str(pol_raw.get("tool_rug_pull_mode", "audit")).lower(),
        tool_rate_limits=dict(pol_raw.get("tool_rate_limits", {})),
    )

    rl_raw = data.get("rate_limit") or {}
    rl = RateLimitConfig(
        per_ip_per_minute=float(rl_raw.get("per_ip_per_minute", 120.0)),
        per_ip_burst=int(rl_raw.get("per_ip_burst", 30)),
        per_client_per_minute=float(rl_raw.get("per_client_per_minute", 240.0)),
        per_client_burst=int(rl_raw.get("per_client_burst", 60)),
    )

    return ProxyConfig(
        listen_host=str(data.get("listen_host", "127.0.0.1")),
        listen_port=int(data.get("listen_port", 8443)),
        public_url=str(data.get("public_url", "https://mcp.example.com")),
        mcp_path=str(data.get("mcp_path", "/mcp")),
        resource_id=str(data.get("resource_id", "")),
        upstream_url=str(data.get("upstream_url", "http://127.0.0.1:9000/mcp")),
        allow_loopback_upstream=bool(data.get("allow_loopback_upstream", True)),
        allow_private_upstream=bool(data.get("allow_private_upstream", False)),
        upstream_timeout_seconds=float(data.get("upstream_timeout_seconds", 30.0)),
        request_timeout_seconds=float(data.get("request_timeout_seconds", 15.0)),
        sse_max_duration_seconds=float(data.get("sse_max_duration_seconds", 300.0)),
        max_body_bytes=int(data.get("max_body_bytes", 1_048_576)),
        allowed_origins=list(data.get("allowed_origins") or []),
        enforce_origin_check=bool(data.get("enforce_origin_check", True)),
        mode=str(data.get("mode", "local_as")),
        db_path=str(data.get("db_path", ":memory:")),
        audit_log_path=data.get("audit_log_path"),
        scopes_supported=list(
            data.get(
                "scopes_supported",
                [
                    "mcp:read",
                    "mcp:tools:list",
                    "mcp:tools:call",
                    "mcp:resources:list",
                    "mcp:resources:read",
                    "mcp:prompts:list",
                    "mcp:prompts:get",
                ],
            )
        ),
        require_resource_indicator=bool(data.get("require_resource_indicator", True)),
        access_token_ttl_seconds=int(data.get("access_token_ttl_seconds", 900)),
        refresh_token_ttl_seconds=int(data.get("refresh_token_ttl_seconds", 86400)),
        auth_code_ttl_seconds=int(data.get("auth_code_ttl_seconds", 120)),
        auto_approve_consent=bool(data.get("auto_approve_consent", False)),
        allow_form_subject=data.get("allow_form_subject"),
        enable_par=bool(data.get("enable_par", True)),
        default_subject=str(data.get("default_subject", "user:local")),
        consent_password_sha256=data.get("consent_password_sha256"),
        dcr=dcr,
        static_clients=static_clients,
        external_idp=ext,
        policy=pol,
        rate_limit=rl,
    )


def load_config(path: str | Path) -> ProxyConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Configuration file root must be a JSON object")
    return config_from_dict(raw)


def generate_starter_config() -> Dict[str, Any]:
    """Generate a hardened starter configuration dictionary."""
    return {
        "listen_host": "127.0.0.1",
        "listen_port": 8443,
        "public_url": "https://mcp.example.com",
        "mcp_path": "/mcp",
        "upstream_url": "http://127.0.0.1:9000/mcp",
        "allow_loopback_upstream": True,
        "allow_private_upstream": False,
        "upstream_timeout_seconds": 30.0,
        "request_timeout_seconds": 15.0,
        "sse_max_duration_seconds": 300.0,
        "max_body_bytes": 1048576,
        "enforce_origin_check": True,
        "allowed_origins": ["https://mcp.example.com"],
        "mode": "local_as",
        "db_path": "/var/lib/remmap-mcp-oauth-proxy/oauth.db",
        "audit_log_path": "/var/log/remmap-mcp-oauth-proxy/audit.jsonl",
        "require_resource_indicator": True,
        "access_token_ttl_seconds": 900,
        "refresh_token_ttl_seconds": 86400,
        "auth_code_ttl_seconds": 120,
        "auto_approve_consent": False,
        "allow_form_subject": False,
        "enable_par": True,
        "scopes_supported": [
            "mcp:read",
            "mcp:tools:list",
            "mcp:tools:call",
            "mcp:resources:list",
            "mcp:resources:read",
            "mcp:prompts:list",
            "mcp:prompts:get",
            "mcp:db:read",
            "mcp:admin",
        ],
        "dcr": {
            "enabled": True,
            "require_initial_access_token": False,
            "rate_limit_per_minute": 10,
            "rate_limit_burst": 5,
            "max_registered_clients": 100,
        },
        "policy": {
            "strict_mode": True,
            "filter_list_responses": True,
            "max_batch_size": 50,
            "reject_duplicate_json_keys": True,
            "tool_poisoning_mode": "audit",
            "tool_rug_pull_mode": "audit",
            "require_scopes_for_sse": ["mcp:read"],
            "method_scopes": {
                "initialize": ["mcp:read"],
                "notifications/initialized": ["mcp:read"],
                "ping": ["mcp:read"],
                "tools/list": ["mcp:tools:list"],
                "tools/call": ["mcp:tools:call"],
                "resources/list": ["mcp:resources:list"],
                "resources/read": ["mcp:resources:read"],
                "prompts/list": ["mcp:prompts:list"],
                "prompts/get": ["mcp:prompts:get"],
            },
            "tool_scopes": {
                "query_database": ["mcp:db:read"],
                "run_migration": ["mcp:admin"],
            },
            "default_tool_scopes": ["mcp:tools:call"],
            "tool_deny_list": ["shell_exec", "eval_code"],
            "tool_rate_limits": {
                "run_migration": {"per_minute": 5, "burst": 2},
            },
            "resource_prefix_scopes": {
                "file:///secrets/": ["mcp:admin"],
            },
            "prompt_scopes": {
                "incident_triage": ["mcp:read"],
            },
        },
        "rate_limit": {
            "per_ip_per_minute": 120,
            "per_ip_burst": 30,
            "per_client_per_minute": 240,
            "per_client_burst": 60,
        },
    }


@dataclass
class ConfigFinding:
    rule_id: str
    severity: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "remediation": self.remediation,
        }


def check_config_security(cfg: ProxyConfig) -> List[ConfigFinding]:
    """Audit a ProxyConfig against 32 security posture rules (CFG001-CFG032)."""
    findings: List[ConfigFinding] = []

    pub = urlsplit(cfg.public_url)
    pub_loopback = is_loopback_host(pub.hostname)

    if pub.scheme.lower() != "https" and not pub_loopback:
        findings.append(
            ConfigFinding(
                "CFG001",
                "CRITICAL",
                f"public_url '{cfg.public_url}' uses plain HTTP on a non-loopback host.",
                "Terminate TLS in front of the proxy and set public_url to https://...",
            )
        )

    ok_res, res_reason, _ = validate_resource_uri(cfg.resource_id, allow_http_loopback=True)
    if not ok_res:
        findings.append(
            ConfigFinding(
                "CFG002",
                "HIGH",
                f"Invalid RFC 8707 resource_id '{cfg.resource_id}': {res_reason}",
                "Set resource_id to a valid canonical HTTPS URI without fragments.",
            )
        )

    if not cfg.require_resource_indicator:
        findings.append(
            ConfigFinding(
                "CFG003",
                "HIGH",
                "require_resource_indicator is disabled; tokens may not be bound to this MCP server (confused-deputy risk).",
                "Set require_resource_indicator: true.",
            )
        )

    all_scopes = set(cfg.scopes_supported)
    for lst in cfg.policy.method_scopes.values():
        all_scopes.update(lst)
    for lst in cfg.policy.tool_scopes.values():
        all_scopes.update(lst)
    all_scopes.update(cfg.policy.default_tool_scopes)
    if any("*" in s for s in all_scopes):
        findings.append(
            ConfigFinding(
                "CFG004",
                "HIGH",
                "Wildcard scope ('*') detected in scopes_supported or policy.",
                "Replace wildcard scopes with least-privilege explicit scopes.",
            )
        )

    if cfg.mode == "local_as" and cfg.dcr.enabled:
        if cfg.dcr.rate_limit_per_minute <= 0 or cfg.dcr.rate_limit_per_minute > 60:
            findings.append(
                ConfigFinding(
                    "CFG005",
                    "MEDIUM",
                    f"DCR rate_limit_per_minute ({cfg.dcr.rate_limit_per_minute}) is missing or too high.",
                    "Set dcr.rate_limit_per_minute between 1 and 30.",
                )
            )
        if cfg.dcr.max_registered_clients <= 0 or cfg.dcr.max_registered_clients > 1000:
            findings.append(
                ConfigFinding(
                    "CFG006",
                    "MEDIUM",
                    f"DCR max_registered_clients ({cfg.dcr.max_registered_clients}) is unbounded or excessively high.",
                    "Cap dcr.max_registered_clients (e.g. 50-500).",
                )
            )
        if cfg.dcr.require_initial_access_token and not cfg.dcr.initial_access_token_sha256:
            findings.append(
                ConfigFinding(
                    "CFG007",
                    "CRITICAL",
                    "dcr.require_initial_access_token is true but initial_access_token_sha256 is unset.",
                    "Provide a strong SHA-256 hash in dcr.initial_access_token_sha256.",
                )
            )

    if cfg.mode == "local_as" and cfg.auto_approve_consent and not pub_loopback:
        findings.append(
            ConfigFinding(
                "CFG008",
                "CRITICAL",
                "auto_approve_consent is enabled on a non-loopback public_url (silent token grant risk).",
                "Set auto_approve_consent: false in production.",
            )
        )

    if cfg.access_token_ttl_seconds > 3600:
        findings.append(
            ConfigFinding(
                "CFG009",
                "MEDIUM",
                f"access_token_ttl_seconds ({cfg.access_token_ttl_seconds}s) exceeds 1 hour.",
                "Use short-lived access tokens (300-1800s) with rotating refresh tokens.",
            )
        )
    if cfg.auth_code_ttl_seconds > 300:
        findings.append(
            ConfigFinding(
                "CFG010",
                "LOW",
                f"auth_code_ttl_seconds ({cfg.auth_code_ttl_seconds}s) exceeds 5 minutes.",
                "Keep authorization codes short-lived (60-120s).",
            )
        )

    if not cfg.policy.strict_mode:
        findings.append(
            ConfigFinding(
                "CFG011",
                "HIGH",
                "policy.strict_mode is false; unknown or malformed JSON-RPC requests may bypass scope checks.",
                "Set policy.strict_mode: true.",
            )
        )

    if cfg.max_body_bytes > 10 * 1024 * 1024 or cfg.max_body_bytes <= 0:
        findings.append(
            ConfigFinding(
                "CFG012",
                "MEDIUM",
                f"max_body_bytes ({cfg.max_body_bytes}) is invalid or > 10 MiB (DoS risk).",
                "Set max_body_bytes between 65536 and 5242880.",
            )
        )

    for sc in cfg.static_clients:
        for ruri in sc.redirect_uris:
            ok, reason = validate_redirect_uri(ruri)
            if not ok:
                findings.append(
                    ConfigFinding(
                        "CFG013",
                        "CRITICAL",
                        f"Static client '{sc.client_id}' has insecure redirect_uri '{ruri}': {reason}",
                        "Use HTTPS or loopback HTTP redirect URIs without wildcards or fragments.",
                    )
                )

    if cfg.mode == "external_idp":
        ext = cfg.external_idp
        if not ext.introspection_url and not ext.jwt_hs256_secret and not ext.jwt_jwks_url and not ext.jwt_jwks:
            findings.append(
                ConfigFinding(
                    "CFG014",
                    "CRITICAL",
                    "mode is 'external_idp' but neither introspection_url nor JWT verification keys are configured.",
                    "Configure external_idp.introspection_url or jwt_jwks_url / jwt_jwks / jwt_hs256_secret.",
                )
            )
        if ext.introspection_url:
            iu = urlsplit(ext.introspection_url)
            if iu.scheme.lower() != "https" and not is_loopback_host(iu.hostname):
                findings.append(
                    ConfigFinding(
                        "CFG015",
                        "CRITICAL",
                        f"external_idp.introspection_url '{ext.introspection_url}' uses plain HTTP.",
                        "Use HTTPS for token introspection.",
                    )
                )
        if "none" in [a.lower() for a in ext.jwt_allowed_algs]:
            findings.append(
                ConfigFinding(
                    "CFG016",
                    "CRITICAL",
                    "external_idp.jwt_allowed_algs includes 'none' (JWT signature bypass).",
                    "Remove 'none' from jwt_allowed_algs.",
                )
            )
        if ext.jwt_hs256_secret is not None:
            if len(ext.jwt_hs256_secret) < 32:
                findings.append(
                    ConfigFinding(
                        "CFG017",
                        "HIGH",
                        "external_idp.jwt_hs256_secret is shorter than 32 characters (weak HMAC key).",
                        "Use at least 32 random bytes (256 bits) for HS256 secrets.",
                    )
                )
            sec_lower = ext.jwt_hs256_secret.lower()
            if shannon_entropy(ext.jwt_hs256_secret) < 3.5 or any(w in sec_lower for w in _WEAK_SECRET_FRAGMENTS):
                findings.append(
                    ConfigFinding(
                        "CFG025",
                        "HIGH",
                        "external_idp.jwt_hs256_secret has low entropy or contains a placeholder word.",
                        "Generate a cryptographically random 32+ byte secret (e.g. openssl rand -base64 48).",
                    )
                )
        if ext.jwt_jwks_url:
            ju = urlsplit(ext.jwt_jwks_url)
            if ju.scheme.lower() != "https" and not is_loopback_host(ju.hostname):
                findings.append(
                    ConfigFinding(
                        "CFG030",
                        "CRITICAL",
                        f"external_idp.jwt_jwks_url '{ext.jwt_jwks_url}' uses plain HTTP.",
                        "Fetch JWKS over HTTPS only.",
                    )
                )
        if ext.jwt_jwks and isinstance(ext.jwt_jwks.get("keys"), list):
            for jwk in ext.jwt_jwks["keys"]:
                if isinstance(jwk, dict) and jwk.get("kty") == "RSA" and isinstance(jwk.get("n"), str):
                    try:
                        n_bits = int.from_bytes(b64url_decode(jwk["n"]), "big").bit_length()
                        if n_bits < 2048:
                            findings.append(
                                ConfigFinding(
                                    "CFG031",
                                    "HIGH",
                                    f"Inline JWKS RSA key (kid={jwk.get('kid', 'unknown')}) is only {n_bits} bits (< 2048).",
                                    "Rotate to at least 2048-bit RSA keys.",
                                )
                            )
                    except Exception:
                        pass
    elif cfg.mode != "local_as":
        findings.append(
            ConfigFinding(
                "CFG018",
                "CRITICAL",
                f"Unknown mode '{cfg.mode}' (expected 'local_as' or 'external_idp').",
                "Set mode to 'local_as' or 'external_idp'.",
            )
        )

    if not cfg.audit_log_path:
        findings.append(
            ConfigFinding(
                "CFG019",
                "LOW",
                "audit_log_path is not configured; SIEM JSONL audit trail will not be persisted.",
                "Set audit_log_path to a writable JSONL file or '-' for stderr.",
            )
        )

    # CFG020: Origin header DNS-rebinding guard
    if not cfg.enforce_origin_check:
        findings.append(
            ConfigFinding(
                "CFG020",
                "HIGH",
                "enforce_origin_check is disabled; MCP endpoint is vulnerable to browser DNS-rebinding attacks.",
                "Set enforce_origin_check: true and configure allowed_origins explicitly.",
            )
        )

    # CFG021: Wildcard or null in allowed_origins
    if any(o.strip().lower() in ("*", "null") for o in cfg.allowed_origins):
        findings.append(
            ConfigFinding(
                "CFG021",
                "HIGH",
                "allowed_origins contains '*' or 'null', defeating DNS-rebinding and CORS protections.",
                "List explicit HTTPS origins in allowed_origins.",
            )
        )

    # CFG022: SQLite persistence & file permissions
    if cfg.mode == "local_as":
        if cfg.db_path == ":memory:" and not pub_loopback:
            findings.append(
                ConfigFinding(
                    "CFG022",
                    "MEDIUM",
                    "db_path is ':memory:' on a non-loopback public_url; revocations and client registrations are lost on restart.",
                    "Use a persistent SQLite file path with 0600 permissions.",
                )
            )
        elif cfg.db_path != ":memory:":
            p = Path(cfg.db_path)
            if p.exists():
                try:
                    mode = os.stat(p).st_mode
                    if stat.S_IMODE(mode) & 0o077:
                        findings.append(
                            ConfigFinding(
                                "CFG022",
                                "HIGH",
                                f"SQLite database '{cfg.db_path}' has overly permissive mode {oct(stat.S_IMODE(mode))}.",
                                "Restrict database file permissions to 0600 (owner read/write only).",
                            )
                        )
                except OSError:
                    pass

    # CFG023: Refresh token TTL
    if cfg.refresh_token_ttl_seconds > 2_592_000:
        findings.append(
            ConfigFinding(
                "CFG023",
                "MEDIUM",
                f"refresh_token_ttl_seconds ({cfg.refresh_token_ttl_seconds}s) exceeds 30 days.",
                "Limit refresh_token_ttl_seconds to <= 30 days (e.g. 86400-604800s).",
            )
        )

    # CFG024: Open DCR without Initial Access Token on public host
    if cfg.mode == "local_as" and cfg.dcr.enabled and not cfg.dcr.require_initial_access_token and not pub_loopback:
        findings.append(
            ConfigFinding(
                "CFG024",
                "LOW",
                "Open DCR is enabled on a non-loopback host without require_initial_access_token.",
                "For private deployments, enable dcr.require_initial_access_token or disable DCR and use static_clients.",
            )
        )

    # CFG026: JSON-RPC batch size DoS cap
    if cfg.policy.max_batch_size <= 0 or cfg.policy.max_batch_size > 200:
        findings.append(
            ConfigFinding(
                "CFG026",
                "MEDIUM",
                f"policy.max_batch_size ({cfg.policy.max_batch_size}) is invalid or > 200 (JSON-RPC batch DoS risk).",
                "Set policy.max_batch_size between 1 and 100.",
            )
        )

    # CFG027: Empty tool_deny_list advisory
    if not cfg.policy.tool_deny_list:
        findings.append(
            ConfigFinding(
                "CFG027",
                "LOW",
                "policy.tool_deny_list is empty; consider explicitly denying high-risk tools.",
                "Add dangerous tool names (e.g. shell_exec, eval_code) to policy.tool_deny_list.",
            )
        )

    # CFG028: Consent form subject spoofing
    if cfg.allow_form_subject is True and not pub_loopback:
        findings.append(
            ConfigFinding(
                "CFG028",
                "CRITICAL",
                "allow_form_subject is enabled on a non-loopback host (identity/subject spoofing risk).",
                "Set allow_form_subject: false so clients cannot spoof arbitrary subjects in consent POSTs.",
            )
        )

    # CFG029: Request & SSE timeouts (Slowloris / resource exhaustion)
    if cfg.request_timeout_seconds <= 0 or cfg.request_timeout_seconds > 120:
        findings.append(
            ConfigFinding(
                "CFG029",
                "MEDIUM",
                f"request_timeout_seconds ({cfg.request_timeout_seconds}s) is missing or > 120s (Slowloris risk).",
                "Set request_timeout_seconds between 5 and 60.",
            )
        )
    if cfg.sse_max_duration_seconds <= 0 or cfg.sse_max_duration_seconds > 3600:
        findings.append(
            ConfigFinding(
                "CFG029",
                "LOW",
                f"sse_max_duration_seconds ({cfg.sse_max_duration_seconds}s) is invalid or > 3600s.",
                "Bound SSE stream duration (e.g. 60-600s).",
            )
        )

    # CFG032: Duplicate JSON key rejection & tool poisoning guard
    if not cfg.policy.reject_duplicate_json_keys:
        findings.append(
            ConfigFinding(
                "CFG032",
                "HIGH",
                "policy.reject_duplicate_json_keys is false; duplicate JSON keys can bypass policy checks.",
                "Set policy.reject_duplicate_json_keys: true.",
            )
        )

    return findings
