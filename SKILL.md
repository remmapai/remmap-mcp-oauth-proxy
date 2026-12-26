---
name: remmap-mcp-oauth-proxy
description: Deploy, harden, and audit OAuth 2.1 + PKCE + RFC 8707 + per-tool scope reverse proxies in front of remote MCP Streamable HTTP servers using zero-dependency Python stdlib.
---

# remmap-mcp-oauth-proxy

Use `remmap-mcp-oauth-proxy` to put an OAuth 2.1 reverse proxy in front of any MCP Streamable HTTP server, verify proxy configurations against 32 security posture rules, or audit remote MCP servers for OAuth 2.1 / RFC 9728 / DNS-rebinding compliance.

## Commands

- **Generate a hardened starter config**:
  ```bash
  remmap-mcp-oauth-proxy init-config --output config.json
  ```
- **Audit a proxy configuration (32 rules: `CFG001`–`CFG032`)**:
  ```bash
  remmap-mcp-oauth-proxy check-config --config config.json --format sarif --fail-on high
  ```
- **Run the reverse proxy**:
  ```bash
  remmap-mcp-oauth-proxy serve --config config.json
  ```
- **Audit a remote MCP endpoint (14 rules: `AUD001`–`AUD014`)**:
  ```bash
  remmap-mcp-oauth-proxy audit https://mcp.example.com/mcp --format sarif
  ```

## Key Security Controls

- Mandatory PKCE `S256`, RFC 8707 resource binding, RFC 9126 PAR, atomic single-use code/refresh replay revocation.
- Pinned-IP SSRF protection, `Origin` header DNS-rebinding defense, HTTP smuggling & query-token rejection.
- Per-tool scopes, per-tool rate limits, canonicalized `resources/read` URI prefix checks, duplicate-JSON-key rejection, and inline `tools/list` poisoning & rug-pull detection.
