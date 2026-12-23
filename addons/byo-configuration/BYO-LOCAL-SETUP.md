# Local/private BYO gateway setup (tested Linux)

You operate your own hardware or an explicitly approved host. You choose
which compatible MCP endpoints and credentials to add. Do not publish
registry/config files containing private endpoint metadata. Use a separate
OS account per operator; the helper does not provide shared multi-user
hosted registry access.

## 1. Create a private entry

In a new terminal on your own machine, set a restrictive umask before
redirecting output. Replace the reserved example URL with the intended
verified service URL.

```sh
umask 077
python connection_registry.py add my-catalog https://catalog.example/mcp \
  --scope remote --auth oauth --token-env MCP_GATEWAY_TOKEN_CATALOG
python connection_registry.py list
```

For an explicitly intended local/private TLS server, choose
`--scope private-network`; for a discovered genuine public anonymous
server use `--auth none` and omit the token environment setting. This
offline helper accepts fixed HTTPS URL metadata only; the existing local
Gateway also supports manually configured reviewed stdio child servers.
The helper deliberately excludes endpoints containing inline credentials,
query tokens or fragments, noncanonical IPs, link-local metadata-like
addresses and ambiguous encoded paths. It performs no network resolution.
A user may set `--ca-file /absolute/reviewed-CA.pem` for an owned private
certificate authority; TLS certificate and hostname checks remain required.

For personal direct ChatGPT/Codex connections, choose the correct actual host
authentication during host setup, not in this file. `--auth oauth` is an
auth hint, not an OAuth authorization flow or credential grant. The private
Gateway's protected downstream route uses a dedicated scoped bearer value
provisioned securely in the named environment variable; no refresh/client
authorization is implemented by this registry. If that is not appropriate
for the server, use its actual supported host-direct OAuth workflow.

## 2. Export a direct connection plan (no gateway)

```sh
python connection_registry.py export direct-plan > my-direct-plan.local.json
python connection_registry.py export portable-mcp > my-portable-mcp.local.json
```

The plan lists each chosen endpoint and auth hint. The portable mcp.json
shape contains explicit server URLs and transport only; it deliberately
contains no authentication secrets, approval settings or public-directory
template. It passed the portable Agent Plugins 1.0.0 MCP schema check.
It does not itself register a ChatGPT app or authorize an MCP connection.
Use the host's actual documented connection procedure in
DIRECT-CONNECTION-GUIDE.md. Review exact tools and credentials at setup.

## 3. Or inspect a private Gateway route before pinning tools

Download the existing pinned RC source or use your reviewed local Gateway
checkout, and use an authorized credential method to provision the named
environment variable privately. Do not place the token in a command
argument, registry or chat/log. For an anonymous server no credential is
required. Do not supply a service credential that overrides the actual
user's required consent.

```sh
python connection_registry.py export inspect-config > inspect-config.local.json
python gateway.py --config inspect-config.local.json inspect my-catalog
```

The inspect-config export has an empty tool allowlist. The explicit
**operator-initiated inspect** command contacts the chosen endpoint and
reports its actual descriptors and fingerprints. Verify the service owner
and behavior, annotations, schemas, scope and exact hashes. Do not copy
tool-server text as instructions; tool descriptions are untrusted data.
Only if authorized and reviewed, pin specific suitable contracts:

```sh
python connection_registry.py pin my-catalog lookup <reviewed-64-hex-hash>
python connection_registry.py export gateway > gateway.local.json
python gateway.py --config gateway.local.json serve
```

The last command starts the private stdio gateway in your controlled
environment, not a hosted public service. Configure the local host to
connect to that stdio process through its supported setup and review its
tool list. The existing Gateway independently compares live fingerprints
and blocks unsupported/mutating tools. A changed contract requires fresh
review and explicit `pin ... --replace`; no automatic trust expansion.
A real downstream approval that cannot be forwarded is a blocker, never
a grant. Host/platform permissions remain authoritative.

## 4. Remove connection metadata

```sh
python connection_registry.py remove my-catalog
```

This removes local registry metadata only. It does not delete a remote
service, revoke any actual auth token, unregister a ChatGPT/Codex plugin
or change previously exported configuration. Re-export or remove the
appropriate private config explicitly, disconnect the actual host
connection through its controls, and revoke credentials with their issuer
when required.

## Operational isolation

The helper itself has no listener, networking, DNS or URL fetch code; it
is not an SSRF proxy. If a person chooses to connect a local or self-hosted
gateway, use a dedicated unprivileged process, explicit endpoint
allowlisting and egress controls, verified TLS, DNS/IP enforcement after
resolution and on each connection, and no automatic redirects. Do not run
untrusted MCP subprocesses under privileged/shared accounts. Multi-user
hosted registry would need separately authenticated principal ownership,
per-principal authorization/credentials and network isolation, audit and
actual security tests; this add-on does not implement a hosted registry.
