# OpenAI Store Readiness Checklist (`experiments/meta-mcp-gateway-v1`)

This repository is **self-host-first**: anyone can run their own isolated Meta-MCP Gateway locally (`local` profile) or on their own HTTPS server (`self-hosted-https` / `store` profile) using Docker or Python.

However, **OpenAI ChatGPT App / MCP Store review itself still requires submitting a live, reviewer-accessible HTTPS `/mcp` endpoint**. That reviewer endpoint can be a lightweight reference or demo deployment running this exact same codebase in `store` profile — without requiring end users to depend on a central multi-tenant server.

## Ready in Code Today
- [x] **Dual-profile separation**: `local` (full stdio/HTTP + custom command tools) vs. `store` / `self-hosted-https` (HTTPS-only, zero host shell/subprocess/RCE).
- [x] **Dynamic meta-MCP toolset**: `add_server`, `remove_server`, `list_servers`, `refresh_servers`, `list_tools`, `call_tool`, `create_tool`, `delete_tool`, `list_custom_tools`.
- [x] **Unified & namespaced routing**: route read-only and read/write tools via `call_tool` or direct `<prefix>__<tool>` / `custom__<name>` calls.
- [x] **SSRF protection (`store` profile)**: blocks `http://`, loopback, private RFC1918, link-local / cloud metadata (`169.254.169.254`), multicast, reserved, unspecified IPs, userinfo, and fragments. Supports optional `--allowed-hosts` allowlist.
- [x] **Safe custom tools (`store` profile)**: declarative `{{var}}` `template` handler (no `exec`/`eval`) and SSRF-protected HTTPS `webhook` handler.
- [x] **OAuth 2.1 / PKCE (`S256`) + RFC 9728 / RFC 8414 / RFC 7591**: `oauth_pkce.py` wired into `create_http_app` (`--oauth-mode builtin` or `external` JWKS/introspection), `WWW-Authenticate: Bearer resource_metadata=...` on 401, issuer + resource/audience binding, and verified `sub` mapped directly to isolated per-tenant HTTP `/mcp` runtimes.
- [x] **Per-tenant isolated storage**: each verified tenant subject maps to a separate mode-`0600` config file inside a mode-`0700` directory.
- [x] **Accurate MCP tool annotations**: `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` accurately reflect each tool's real side effects (`call_tool` is NOT falsely marked read-only).
- [x] **Built-in legal & support pages**: `GET /privacy`, `GET /terms`, and `GET /support` served directly by the gateway with configurable publisher identity and support email.
- [x] **Synthetic downstream review server**: `synthetic_downstream_server.py` (optional `docker compose --profile review-demo up`) providing zero-PII synthetic catalog and note tools for OpenAI reviewers.
- [x] **Operator tooling (zero secrets in git)**: `deploy/provision_reviewer.py` (PBKDF2-SHA256 user store generator), `deploy/nginx-meta-mcp.conf`, and `scripts/render_plugin_manifest.py` (generates validated `plugin.json` once a real HTTPS domain is live).
- [x] **Self-host packaging**: `Dockerfile`, `docker-compose.yml`, `/healthz` endpoint, and optional bearer token gate (`MCP_GATEWAY_AUTH_TOKEN`).

## Remaining Operator Actions (External / Live Infrastructure)
- [ ] **Push branch to GitHub**: apply the patch and push `experiments/meta-mcp-gateway-v1` from `geth`.
- [ ] **Deploy live HTTPS `/mcp` endpoint**: start `meta-gateway serve-http --profile store --oauth-mode builtin --public-base-url https://<your-host>` (plus optional `synthetic-downstream-mcp`) behind TLS on `geth` using `deploy/nginx-meta-mcp.conf`.
- [ ] **Provision reviewer account & render `plugin.json`**: run `deploy/provision_reviewer.py` outside git to generate an isolated reviewer login, run `scripts/render_plugin_manifest.py --base-url https://<your-host>`, and submit the reviewer credentials + synthetic downstream URL in the OpenAI developer portal.

## Optional Managed Hosting Note
While free self-hosting is the default, the maintainer may optionally offer a managed hosted instance paid via cryptocurrency fee. Any billing/payment flow is kept **completely decoupled** from this MCP gateway codebase and the OpenAI Store review endpoint (no crypto billing tools or wallet addresses exist inside MCP tool calls).
