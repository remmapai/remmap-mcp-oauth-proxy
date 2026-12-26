# remmap-mcp-oauth-proxy

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)]()

A lightweight, **zero-dependency**, self-hosted **OAuth 2.1 reverse proxy** for remote Model Context Protocol (MCP) servers.

Drop it in front of any local or internal MCP Streamable HTTP server to get full MCP Authorization Spec compliance (2025-03-26 / 2025-06-18 / 2025-11-25), mandatory PKCE `S256`, RFC 8707 audience binding, Dynamic Client Registration, per-tool JSON-RPC 2.0 scope enforcement, list-response filtering, and SIEM-ready JSONL audit logging—without paying $99–$500+/mo for a hosted MCP gateway.

## Security & Protocol Features

- **RFC 9728 Protected Resource Metadata**: `GET /.well-known/oauth-protected-resource` (root and per-path) plus RFC 9728 / RFC 6750 `WWW-Authenticate: Bearer resource_metadata="..."` on `401` and `error="insufficient_scope", scope="..."` step-up headers on `403`.
- **RFC 8414 Authorization Server Metadata**: `GET /.well-known/oauth-authorization-server` advertising `code_challenge_methods_supported: ["S256"]`.
- **OAuth 2.1 Authorization Code + Mandatory PKCE (`S256` only)**: Rejects `plain`, missing `code_challenge`, and mismatched `code_verifier` with constant-time verification (`hmac.compare_digest`).
- **RFC 8707 Resource Indicators (Anti-Confused-Deputy)**: Binds tokens strictly to this MCP server's canonical `resource_id` (`aud`). Tokens issued for Server A are rejected on Server B.
- **RFC 7591 Dynamic Client Registration (DCR)**: Strict `redirect_uri` validation (HTTPS or loopback `127.0.0.1`/`[::1]`/`localhost`; blocks wildcards, fragments, `javascript:`, `data:`, and open redirects), optional Initial Access Token gating, per-IP rate limiting, and max client cap.
- **Two Auth Modes**:
  - **`local_as` (Self-Contained Authorization Server)**: SQLite store holding SHA-256 hashes of all tokens and auth codes (zero plaintext at rest), single-use auth codes where replay immediately revokes issued tokens, refresh-token rotation where reuse revokes the entire token family, RFC 7009 revocation (`POST /oauth/revoke`), and CSRF-protected consent UI.
  - **`external_idp` (Resource Server Mode)**: RFC 7662 token introspection (with short TTL cache and SSRF-guarded HTTP client) plus pure-stdlib JWT verification (`HS256`/`HS384`/`HS512` and `RS256`/`RS384`/`RS512` via JWKS) rejecting `alg: none` and algorithm-confusion attacks.
- **MCP Streamable HTTP JSON-RPC 2.0 Policy Engine**:
  - Inspects single requests **and** JSON-RPC batch arrays on `POST /mcp` (blocking batch-bypass attacks) plus SSE `GET /mcp`.
  - Enforces per-method, per-tool (`tools/call` + `tool_deny_list`), per-URI-prefix (`resources/read`), and per-prompt (`prompts/get`) scopes.
  - Automatically filters `tools/list`, `resources/list`, and `prompts/list` responses so clients only see items their token scopes authorize.
  - Strict fail-closed mode on malformed JSON-RPC or unknown methods.
- **Hardened Reverse Proxy**:
  - SSRF-guarded upstream forwarding (blocks cloud metadata IPs and upstream 3xx redirects).
  - Strips untrusted client headers (`Authorization`, `Cookie`, `X-Forwarded-*`, `X-MCP-*`, hop-by-hop) and injects verified `X-MCP-Subject`, `X-MCP-Client-ID`, `X-MCP-Scopes`, and `X-Request-ID`.
  - Bounded body reads (`413 Payload Too Large`), per-IP and per-client token-bucket rate limiting (`429 Too Many Requests`), and strict security response headers.
- **SIEM-Ready JSONL Audit Log**: Structured JSONL telemetry for every auth, DCR, token, replay-detection, revocation, and MCP tool-call decision. Never logs raw tokens, auth codes, or secrets (uses non-reversible `sha256:<12-hex>` fingerprints).

## Installation

```bash
pip install remmap-mcp-oauth-proxy
```

Requires Python 3.10+. Zero external runtime dependencies.

## Quick Start

```bash
# 1. Generate a hardened starter config
remmap-mcp-oauth-proxy init-config --output config.json

# 2. Verify config security posture
remmap-mcp-oauth-proxy check-config --config config.json

# 3. Start the reverse proxy in front of your local MCP server
remmap-mcp-oauth-proxy serve --config config.json

# 4. Audit any remote MCP server for OAuth 2.1 & RFC 9728 compliance
remmap-mcp-oauth-proxy audit https://mcp.example.com/mcp
```

## CLI Reference

| Command | Purpose |
| --- | --- |
| `remmap-mcp-oauth-proxy serve --config <path> [--host H] [--port P]` | Run the OAuth 2.1 MCP reverse proxy |
| `remmap-mcp-oauth-proxy check-config --config <path> [--fail-on high] [--format text\|json]` | Validate config security posture (19 rules: `CFG001`–`CFG019`) |
| `remmap-mcp-oauth-proxy audit <url> [--allow-loopback] [--active-dcr-probe] [--format text\|json]` | Probe a remote MCP endpoint for OAuth 2.1 / RFC 9728 / PKCE compliance (`AUD001`–`AUD008`) |
| `remmap-mcp-oauth-proxy init-config [--output <path>]` | Print or write a hardened starter config JSON |

## Deployment

- **Docker**: Non-root minimal image included in `Dockerfile`.
- **systemd**: Hardened unit file with `ProtectSystem=strict`, `NoNewPrivileges=yes`, and empty capability set in `deploy/remmap-mcp-oauth-proxy.service`.
- **GitHub Action**: Run `check-config` or `audit` directly in CI using `action.yml`.

Always terminate TLS in front of `remmap-mcp-oauth-proxy` (e.g., Caddy, Nginx, Envoy, or Cloudflare Tunnel) and set `public_url` to your `https://` origin.

## License

MIT © [RemMap](https://remmap.com/tools)
