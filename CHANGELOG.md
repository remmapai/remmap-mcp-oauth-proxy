# Changelog

All notable changes to `remmap-mcp-oauth-proxy` are documented in this file.

## [0.2.0] - 2026-12-26

### Security Fixes & Hardening
- **Pinned-IP SSRF Protection**: Replaced re-resolving HTTP/HTTPS connections in upstream proxying, JWKS/introspection fetches, and the live auditor with `PinnedHTTPConnection` / `PinnedHTTPSConnection` (eliminating DNS-rebinding TOCTOU races while preserving TLS SNI and hostname verification). Expanded IP blocking to cover CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), IPv4-mapped IPv6, NAT64, 6to4, Teredo, and non-global addresses.
- **`Origin` Header DNS-Rebinding Guard**: Added MCP-spec `Origin` header validation on `/mcp` and `/oauth/*` endpoints, rejecting untrusted origins and `Origin: null` with `403 Forbidden`.
- **Atomic SQLite Single-Use Token & Code Consumption**: Enabled `PRAGMA busy_timeout=5000`, `0600` DB file permissions, and atomic `UPDATE ... WHERE used_at IS NULL` / `rotated_at IS NULL` CAS with `rowcount == 1` verification, closing concurrency race conditions on auth-code replay, refresh-token rotation, and CSRF nonces.
- **HTTP Request Smuggling & Slowloris Defense**: Rejected `Content-Length` + `Transfer-Encoding` desyncs, duplicate `Content-Length` or `Authorization` headers, and `..`/control-char request paths with `400 Bad Request`, plus per-connection socket timeouts.
- **OAuth 2.1 §5.1.2 Query-String Token Rejection**: Explicitly rejected `?access_token=...` on `/mcp` with `400 invalid_request` before forwarding or logging.
- **Consent Form Subject-Spoofing Fix**: Prevented attacker-controlled `subject` POST form fields from overriding `default_subject` unless explicitly enabled (`allow_form_subject`).
- **`resources/read` & `resources/list` URI Canonicalization**: Added multi-pass percent-decoding, backslash normalization, scheme/host lowercasing, and dot-segment resolution to block `../`, `%2e%2e`, `%252e%252e`, and mixed-case prefix allowlist bypasses.
- **JSON-RPC Policy Hardening**: Rejected duplicate JSON keys via `object_pairs_hook`, added `max_batch_size` DoS caps, and rejected control characters and leading/trailing whitespace in `method`, `params.name`, and `params.uri`.
- **Hardened External JWT & Introspection Verification**: Added token size caps (`jwt_max_token_bytes`), RFC 7515 `crit` header rejection, `typ` enforcement (`jwt_required_typ`, rejecting `refresh+jwt`/`logout+jwt`), strict non-boolean numeric checks for `exp`/`nbf`/`iat`, future-`iat` rejection, `azp` allowlist validation, JWK `alg`/`use` pinning, automatic JWKS cache refresh on `kid` rotation, and `iss`/`nbf` checks on RFC 7662 introspection.
- **Basic vs. Form `client_id` Mismatch Check**: Rejected conflicting `client_id` values between `Authorization: Basic` and form body on `/oauth/token` and `/oauth/par`.

### New Features
- **RFC 9126 Pushed Authorization Requests (PAR)**: Added `POST /oauth/par` and `request_uri` consumption on `GET /oauth/authorize`, advertised in RFC 8414 metadata.
- **True Streaming SSE Passthrough**: Added incremental `text/event-stream` streaming with bounded duration (`sse_max_duration_seconds`) and inline multi-line SSE event filtering.
- **MCP Tool Poisoning & Rug-Pull Detection**: Added inline `tools/list` inspection for invisible Unicode, prompt-injection directives, and schema-hash drift (`tool_poisoning_mode` and `tool_rug_pull_mode`: `off` / `audit` / `block`) with SIEM alerts.
- **Per-Tool Rate Limiting**: Added `policy.tool_rate_limits` for tighter burst/minute limits on high-risk tools.
- **Expanded `check-config` (32 Rules) & `audit` (14 Rules) + SARIF 2.1.0 Output**: Added `CFG020`–`CFG032` and `AUD009`–`AUD014`, plus `--format sarif` on both `check-config` and `audit` for GitHub Code Scanning.

## [0.1.0] - 2026-12-26

- Initial release: zero-dependency OAuth 2.1 + PKCE S256 + RFC 8707 + RFC 9728 + DCR + per-tool MCP scope reverse proxy, 19-rule `check-config`, and 8-rule live `audit` CLI.
