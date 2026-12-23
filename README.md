# MCP Gateway

**Experimental local, single-user release (0.1.1).** Aggregate explicitly added MCP
servers into one standard MCP tool catalog. Each connector is a named route;
tools keep their original input/output schemas and reviewed annotations.
Admin-defined connectors use native stdio or a fixed HTTPS Streamable HTTP URL.

This is a routing and interoperability tool, **not an approval workaround**. It
cannot grant ChatGPT permissions, override a denial, emulate consent, or make
a downstream tool trusted. The current release deliberately forwards only
administrator-reviewed tools explicitly marked read-only AND non-destructive;
even those may still need host approvals. Elicitation, remote task execution,
OAuth delegation, resources and prompts are not yet supported. A downstream
approval interaction that cannot be supported fails closed; no retries.

## Local setup

Python 3.11+; the tested SDK version is pinned in pyproject.toml.
Use a clean environment:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
python -m unittest -v test_gateway test_https test_consent
```

A local operator prepares a config file:

```json
{"version":1,"profile":"private-local","connectors":[
 {"id":"catalog","transport":"streamable-http",
  "url":"https://example.invalid/mcp","tools":[]}
]}
```

Replace the placeholder with a verified endpoint under the operator's control.
For a server that uses a dedicated downstream service credential, set
`token_env` to the name of a distinct `MCP_GATEWAY_TOKEN_*` environment
variable provisioned privately for that specific server. For an endpoint with a
reviewed private certificate authority, an optional `ca_file` may identify an
absolute local PEM CA bundle. This adds a trust root for that connector only;
hostname and certificate validation remain enabled. Arbitrary CA settings cannot
be specified in MCP calls. The gateway never sends an incoming host token
downstream. Local stdio configs use `command` (absolute executable path) and
`args` (array), chosen only by the trusted local operator. Only install/run
known and trusted executables; they have the operating system privileges of
the gateway user.

Inspect the downstream catalog manually:

```sh
mcp-gateway --config gateway.local.json inspect catalog
```

Review the descriptor and server trust independently. Add selected tools by
their exact original `name` and `sha256` fingerprint to `tools` in the
connector config. Then configure a local MCP client to launch
`mcp-gateway --config /absolute/path/gateway.local.json serve` over stdio.
Restart after editing a configuration. Names such as `catalog__lookup`
identify the exact origin. The gateway rechecks the approved fingerprint before
every call; changed/removed tools are unavailable until reviewed again.

Do not commit local config or credentials. The stdio client and its gateway
process act as a single principal under local OS authorization. Do not expose
this process over an unauthenticated HTTP tunnel or share it with another
principal. See SECURITY.md.

## Fixed public-demo profile

Run `mcp-gateway-demo` (or `python public_demo.py`) as the local stdio MCP
server. This separate entry point has no connector management, credential,
URL, executable or arbitrary dispatcher options. It exposes exactly two
read-only tools, `alpha__lookup` and `beta__lookup`, populated by two child
MCP servers containing fixed synthetic data. Try the item apple in alpha,
orange in beta, or an absent item. Public hosting is not implemented.

The isolated HTTPS test suite starts a temporary loopback-only listener and
generates a new test certificate and synthetic credentials. It does not use
external endpoints or production secrets. OpenSSL must be installed to run it.

## Scope and status

* Standard MCP list/call with no free-form remote execution or generic
  dispatch tool.
* Operator-side configuration, not model-callable connector management.
* Scoped, dedicated HTTPS credentials; no token passthrough or redirects.
* Schema/annotation fingerprint pinning and independent request validation.
* Fail-closed unsupported/changed contracts; bounded catalogs/requests,
  concurrency and timeouts; no tool-call retries.
* Demo uses synthetic data only. Synthetic TLS loopback tests cover the HTTPS client. No live private service or production
  deployment is included.
* A future public ChatGPT app must use a separate fixed reviewed catalog,
  verified HTTPS and suitable OAuth per-user authorization, and pass the
  actual OpenAI review process. GitHub publication alone is not submission.

References: [MCP specification](https://modelcontextprotocol.io/specification/2025-06-18),
[MCP security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices),
[Python SDK](https://github.com/modelcontextprotocol/python-sdk).
