# Meta-MCP Gateway (`experiments/meta-mcp-gateway-v1`)

A **self-host-first Meta-MCP Gateway** in Python 3.11+ (`mcp==1.29.0`). Register other MCP servers dynamically over MCP, create your own custom tools, and invoke both read-only and read/write tools through one unified `call_tool` meta-tool (or direct `<server>__<tool>` / `custom__<name>` namespaced calls).

## What Replaced / Extended `0.1.1`
The original `0.1.1` implementation in `gateway.py` (kept intact for reference/regression) was a static, operator-only read-only proxy that blocked dynamic connector management, custom tools, unified dispatch, and non-read-only tools.

`meta_gateway.py` adds:
- **Dynamic server management** exposed right over MCP and persisted atomically to disk: `add_server`, `remove_server`, `list_servers`, `refresh_servers`.
- **Unified routing + direct namespacing**: `list_tools` (searchable/filterable), `call_tool` (supports read-only **and** read/write stateful tools — no artificial read-only lockout), plus direct `<prefix>__<tool>` and `custom__<name>` exposure on the MCP `list_tools` surface.
- **Custom ("make your own") tools**: `create_tool`, `delete_tool`, `list_custom_tools`.
- **Dual-profile architecture**:
  - `local` (default): single-user stdio/HTTP operator profile supporting `stdio` & `streamable-http` downstream servers, and `template`, `webhook`, and `command` (local subprocess/script) custom tools.
  - `store` (alias `self-hosted-https`): safe HTTPS Streamable HTTP profile aligned with OpenAI Store review — disables `stdio` and `command` execution, enforces HTTPS + SSRF protection (blocking loopback, RFC1918, link-local / cloud metadata IPs, userinfo, and fragments), isolates state per tenant/user, and exposes accurate MCP tool annotations.

## Quickstart (Self-Host-First)

### Option 1: Docker Compose (recommended for HTTPS self-hosting)
```sh
docker compose up -d --build
```
The container runs `meta_gateway.py serve-http --profile self-hosted-https` on `127.0.0.1:8080` with persistent state in the `gateway_data` volume and a health check at `GET /healthz`. Place it behind your own TLS reverse proxy (Caddy, Nginx, Cloudflare Tunnel, etc.) to expose `https://YOUR-DOMAIN/mcp`.

Set `MCP_GATEWAY_AUTH_TOKEN` in a local `.env` file to require `Authorization: Bearer <token>` on `/mcp`.

### Option 2: Local Python (`local` profile, stdio)
```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"

# Run over stdio for any local MCP client
python3 meta_gateway.py serve --profile local --config ~/.mcp-gateway/meta.local.json
```

### Option 3: Local Python (`store` / `self-hosted-https` profile, HTTP)
```sh
python3 meta_gateway.py serve-http --profile self-hosted-https --host 127.0.0.1 --port 8080 --state-dir ./data
```

## Tools Exposed

| Tool | Purpose | Annotations (`readOnly` / `destructive` / `openWorld`) |
| --- | --- | --- |
| `add_server` | Register a downstream MCP server (`stdio` or `streamable-http`), persist it, connect, and discover tools | `false` / `false` / `true` |
| `remove_server` | Disconnect and remove a registered server | `false` / `true` / `false` |
| `list_servers` | Show registered servers, transport, status, and tool counts | `true` / `false` / `false` |
| `refresh_servers` | Re-discover tools from all or one registered server | `false` / `false` / `true` |
| `list_tools` | Search/list tools across all registered servers and custom tools | `true` / `false` / `false` |
| `call_tool` | Unified meta-tool to invoke any downstream or custom tool (`server="custom"`) | `false` / `false` / `true` |
| `create_tool` | Define a custom persisted tool (`template`, `webhook`, or local-only `command`) | `false` / `false` / `true` |
| `delete_tool` | Delete a custom tool | `false` / `true` / `false` |
| `list_custom_tools` | List custom user-defined tools | `true` / `false` / `false` |

In addition, every discovered downstream tool is exposed directly as `<prefix>__<tool>` and every custom tool as `custom__<name>`.

## Security Notes
- **Never commit secrets or local configs** (`*.local.json`, `.env`). Use `token_env` to reference environment variables for downstream Bearer tokens.
- **`local` profile is single-user only**: it allows launching arbitrary `stdio` servers and `command` custom tools with your OS privileges. Do not expose `local` profile to untrusted callers or public networks.
- **`store` / `self-hosted-https` profile** disables `stdio` and `command` handlers, enforces HTTPS + SSRF blocking, isolates per-tenant config files (`0600` in `0700` dir), and supports optional `--allowed-hosts` outbound allowlisting.
- For OpenAI ChatGPT App / MCP Store submission gates and checklist, see [OPENAI_STORE_READINESS.md](OPENAI_STORE_READINESS.md).

## Optional Managed Hosting (paid via cryptocurrency fee)
Free self-hosting is the default. An optional managed hosted tier (paid via cryptocurrency fee) may be offered separately through:

- Contact / billing URL: `<CONTACT_OR_BILLING_URL_PLACEHOLDER>`

Crypto payment/billing is intentionally kept **completely decoupled** from this MCP gateway codebase and the OpenAI Store review endpoint (no wallets, prices, or payment processors are hardcoded here).

## Tests
```sh
python3 -m unittest -v test_meta_gateway
```
Covers full `local` lifecycle (dynamic add/list/refresh/call_tool/direct namespaced stateful read+write calls/custom template & command tools/config persistence across restart/remove_server/error handling) and `store` profile guarantees (SSRF blocking, no subprocess/exec, per-tenant isolation, accurate tool annotations, `/healthz` + auth gate).

Legacy `0.1.1` files (`gateway.py`, `public_demo.py`, `demo_server.py`, `sample_catalog.py`, `test_gateway.py`, `test_https.py`, `test_consent.py`) remain untouched for backward compatibility.
