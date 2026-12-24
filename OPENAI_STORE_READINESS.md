# OpenAI Store Readiness Checklist (`experiments/meta-mcp-gateway-v1`)

This repository is **self-host-first**: anyone can run their own isolated Meta-MCP Gateway locally (`local` profile) or on their own HTTPS server (`self-hosted-https` / `store` profile) using Docker or Python.

However, **OpenAI ChatGPT App / MCP Store review itself still requires submitting a live, reviewer-accessible HTTPS `/mcp` endpoint**. That reviewer endpoint can be a lightweight reference or demo deployment running this exact same codebase in `store` profile — without requiring end users to depend on a central multi-tenant server.

## Ready in Code Today
- [x] **Dual-profile separation**: `local` (full stdio/HTTP + custom command tools) vs. `store` / `self-hosted-https` (HTTPS-only, zero host shell/subprocess/RCE).
- [x] **Dynamic meta-MCP toolset**: `add_server`, `remove_server`, `list_servers`, `refresh_servers`, `list_tools`, `call_tool`, `create_tool`, `delete_tool`, `list_custom_tools`.
- [x] **Unified & namespaced routing**: route read-only and read/write tools via `call_tool` or direct `<prefix>__<tool>` / `custom__<name>` calls.
- [x] **SSRF protection (`store` profile)**: blocks `http://`, loopback, private RFC1918, link-local / cloud metadata (`169.254.169.254`), multicast, reserved, unspecified IPs, userinfo, and fragments. Supports optional `--allowed-hosts` allowlist.
- [x] **Safe custom tools (`store` profile)**: declarative `{{var}}` `template` handler (no `exec`/`eval`) and SSRF-protected HTTPS `webhook` handler.
- [x] **Per-tenant isolated storage**: each tenant ID maps to a separate mode-`0600` config file inside a mode-`0700` directory.
- [x] **Accurate MCP tool annotations**: `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` accurately reflect each tool's real side effects (`call_tool` is NOT falsely marked read-only).
- [x] **Self-host packaging**: `Dockerfile`, `docker-compose.yml`, `/healthz` endpoint, and optional bearer token gate (`MCP_GATEWAY_AUTH_TOKEN`).

## Required External / Operator Gates Before Submission
- [ ] **Live HTTPS `/mcp` endpoint**: deploy `store` profile behind verified TLS (e.g., Caddy, Nginx, Cloudflare Tunnel, Fly.io, or Kubernetes Ingress). Do not invent URLs in `openai-plugin.template.json`.
- [ ] **OAuth 2.1 / PKCE per-user auth**: wire a verified authorization server (issuer, audience/resource binding, token introspection/JWKS validation, and authenticated subject mapped to `tenant_id`).
- [ ] **Verified publisher metadata**: replace placeholders with real domain, privacy policy URL, terms of service URL, support contact email/URL, homepage URL, and app icon.
- [ ] **Reviewer test instructions & demo access**: supply a synthetic downstream HTTPS MCP endpoint and isolated reviewer account credentials via the OpenAI developer submission portal (never commit credentials to git).
- [ ] **Final manifest validation & ZIP**: rename `openai-plugin.template.json` to `plugin.json` only after populating real URLs, validate against the official OpenAI schema, and run live ChatGPT integration checks.

## Optional Managed Hosting Note
While free self-hosting is the default, the maintainer may optionally offer a managed hosted instance paid via cryptocurrency fee. Any billing/payment flow is kept **completely decoupled** from this MCP gateway codebase and the OpenAI Store review endpoint (no crypto billing tools or wallet addresses exist inside MCP tool calls).
