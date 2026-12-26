# remmap-mcp-oauth-proxy

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)]()

A lightweight, **zero-dependency**, self-hosted **OAuth 2.1 reverse proxy** for remote Model Context Protocol (MCP) servers.

Drop it in front of any local or internal MCP Streamable HTTP server to get full MCP Authorization Spec compliance (2025-03-26 / 2025-06-18 / 2025-11-25), mandatory PKCE `S256`, RFC 8707 audience binding, RFC 9126 Pushed Authorization Requests (PAR), Dynamic Client Registration, pinned-IP SSRF protection, `Origin` DNS-rebinding defense, per-tool JSON-RPC 2.0 scope & rate-limit enforcement, inline `tools/list` poisoning/rug-pull detection, true streaming SSE passthrough, SARIF 2.1.0 security auditing, and SIEM-ready JSONL audit logging—without paying for a hosted MCP gateway.

## Security & Protocol Features

- **RFC 9728 Protected Resource Metadata**: `GET /.well-known/oauth-protected-resource` (root and per-path) plus RFC 9728 / RFC 6750 `WWW-Authenticate: Bearer resource_metadata="..."` on `401` and `error="insufficient_scope", scope="..."` step-up headers on `403`.
- **RFC 8414 Authorization Server Metadata**: `GET /.well-known/oauth-authorization-server` advertising `code_challenge_methods_supported: ["S256"]` and `pushed_authorization_request_endpoint`.
- **OAuth 2.1 Authorization Code + Mandatory PKCE (`S256` only) + RFC 9126 PAR**: Rejects `plain`, missing `code_challenge`, mismatched `code_verifier`, and Bearer tokens in URI query strings (OAuth 2.1 §5.1.2). Supports single-use Pushed Authorization Requests at `POST /oauth/par`.
- **RFC 8707 Resource Indicators (Anti-Confused-Deputy)**: Binds tokens strictly to this MCP server's canonical `resource_id` (`aud`). Tokens issued for Server A are rejected on Server B.
- **RFC 7591 Dynamic Client Registration (DCR)**: Strict `redirect_uri` validation (HTTPS or loopback `127.0.0.1`/`[::1]`/`localhost`; blocks wildcards, fragments, `javascript:`, `data:`, and open redirects), optional Initial Access Token gating, per-IP rate limiting, and max client cap.
- **Two Auth Modes**:
  - **`local_as` (Self-Contained Authorization Server)**: SQLite WAL-mode store (`0600` file permissions, `busy_timeout=5000`) holding SHA-256 hashes of all tokens and auth codes (zero plaintext at rest). Uses atomic `UPDATE ... WHERE used_at IS NULL` CAS to defeat concurrent auth-code and refresh-token replay races, revoking the entire token family immediately on replay. Enforces strict refresh-token scope non-escalation, RFC 7009 revocation (`POST /oauth/revoke`), and CSRF/XSS-hardened consent UI with subject-spoofing protection.
  - **`external_idp` (Resource Server Mode)**: Pinned-IP SSRF-guarded RFC 7662 token introspection (checking `active`, `aud`, `iss`, `nbf`, `exp`) plus hardened pure-stdlib JWT verification (`HS256`/`HS384`/`HS512` and `RS256`/`RS384`/`RS512` via JWKS) with token size caps, `crit` header rejection, `typ` enforcement (`at+jwt`), `azp` validation, `iat`/`nbf`/`exp` numeric checks, JWK `alg`/`use` pinning, and automatic JWKS cache refresh on `kid` rotation.
- **MCP Streamable HTTP JSON-RPC 2.0 Policy Engine**:
  - Inspects single requests **and** bounded JSON-RPC batch arrays (`max_batch_size`) on `POST /mcp` plus SSE `GET /mcp`.
  - Rejects duplicate JSON keys (preventing parser-differential policy bypasses) and control characters / whitespace tricks in `method`, `params.name`, and `params.uri`.
  - Canonicalizes `resources/read` and `resources/list` URIs against `..`, percent-encoding (`%2e%2e`, `%252e%252e`), backslashes, and case tricks so prefix allowlists cannot be bypassed.
  - Enforces per-method, per-tool (`tools/call` + `tool_deny_list` + `tool_rate_limits`), per-URI-prefix (`resources/read`), and per-prompt (`prompts/get`) policies.
  - Automatically filters `tools/list`, `resources/list`, and `prompts/list` responses (JSON and streaming multi-line SSE) and detects **MCP tool poisoning** (invisible Unicode, prompt-injection directives) and **rug-pull schema drift** (`audit` or `block` mode) with SIEM alerts.
- **Hardened Reverse Proxy & Transport Defense**:
  - **Pinned-IP SSRF Protection**: Resolves DNS once, validates every IP against loopback, private, link-local, cloud metadata, CGNAT (`100.64.0.0/10`), benchmarking, IPv4-mapped IPv6, NAT64, 6to4, and Teredo ranges, and connects directly to the validated IP while preserving TLS SNI and certificate verification.
  - **`Origin` Header DNS-Rebinding Guard**: Enforces trusted `Origin` headers (rejecting untrusted origins and `Origin: null` with `403 Forbidden`).
  - **HTTP Smuggling & Slowloris Defense**: Rejects `Content-Length` + `Transfer-Encoding` desyncs, duplicate `Content-Length` or `Authorization` headers, path traversal (`..`), and enforces per-connection socket timeouts.
  - **True Streaming SSE Passthrough**: Streams `text/event-stream` responses incrementally with bounded duration and inline event filtering.
- **SIEM-Ready JSONL Audit Log**: Structured JSONL telemetry for every auth, DCR, PAR, token, replay-detection, poisoning/rug-pull, revocation, and MCP tool-call decision. Never logs raw tokens, auth codes, or secrets (uses non-reversible `sha256:<12-hex>` fingerprints).

## Installation

```bash
pip install remmap-mcp-oauth-proxy
```

Requires Python 3.10+. Zero external runtime dependencies.

## Quick Start

```bash
# 1. Generate a hardened starter config
remmap-mcp-oauth-proxy init-config --output config.json

# 2. Verify config security posture (32 rules: CFG001-CFG032; supports text, json, sarif)
remmap-mcp-oauth-proxy check-config --config config.json --format sarif

# 3. Start the reverse proxy in front of your local MCP server
remmap-mcp-oauth-proxy serve --config config.json

# 4. Audit any remote MCP server for OAuth 2.1 & RFC 9728 compliance (14 rules: AUD001-AUD014)
remmap-mcp-oauth-proxy audit https://mcp.example.com/mcp --format sarif
```

## CLI Reference

| Command | Purpose |
| --- | --- |
| `remmap-mcp-oauth-proxy serve --config <path> [--host H] [--port P]` | Run the OAuth 2.1 MCP reverse proxy |
| `remmap-mcp-oauth-proxy check-config --config <path> [--format text\|json\|sarif] [--fail-on ...]` | Audit proxy config against 32 security posture rules (`CFG001`–`CFG032`) |
| `remmap-mcp-oauth-proxy audit <url> [--format text\|json\|sarif] [--allow-loopback] [--active-dcr-probe]` | Live OAuth 2.1, RFC 9728, DNS-rebinding, and security-header compliance scan (`AUD001`–`AUD014`) |
| `remmap-mcp-oauth-proxy init-config [--output <path>]` | Generate a hardened starter configuration JSON |

## License

MIT — see [LICENSE](LICENSE).
