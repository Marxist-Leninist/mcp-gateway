# Security model and known limitations

## Trust boundaries

The local operator chooses and trusts each downstream endpoint and executable,
reviews semantics (read-only annotations are hints, not proof), approves exact
descriptors, and provisions a dedicated credential only for its intended
HTTPS endpoint. A local MCP host controls whether it allows a tool call.
The gateway does not impersonate any user, forward host credentials, intercept
or fake consent, or replace a denied route with another server.

The config is local trusted-administrator input. Model arguments cannot change
routes, URLs, commands, credentials or tool lists. The single-principal stdio
process must not be exposed as a multi-user service.

## Controls

- Fixed configured HTTPS URLs with TLS verification; no redirects or system
  proxy inheritance. Do not permit endpoints you have not reviewed.
- Dedicated reserved `MCP_GATEWAY_TOKEN_*` environment credential per connector; no secrets in config. Only explicitly configured CA files augment the connector trust roots. Default certificate verification uses the CA bundle, not proxy or SSL_CERT_FILE environment settings.
- Fixed, namespaced routes and SHA-256 descriptor pinning before calls;
  duplicate tools/catalogs and remote JSON schema references rejected.
- Only explicit readOnlyHint=true and destructiveHint=false are eligible.
  Actual read-only semantics require independent assessment by the operator.
- Unsupported task/UI metadata is blocked. SDK defaults reject unsupported
  elicitation/sampling; downstream refusal never becomes success.
- Exactly one tool-call attempt. Timeouts can leave unknown outcomes and must
  not be treated as failures safe to retry.
- No logs of raw request arguments, responses or tokens in gateway logs.
  Downstream executables have their own logging responsibility.

## Limitations

Not production hardened. The fixed synthetic demo has no external server configuration and runs over local stdio only. DNS rebinding, process isolation, request framing
limits before SDK parsing, egress firewall, OAuth 2.1 resource authorization,
principal identity binding, consent forwarding, audit/event persistence,
and full resource/prompt support need additional work for hosted multi-user
operation. There is no public HTTP listener. Do not run untrusted connectors
or expose internal infrastructure to third parties. Use an OS sandbox and
least privileges for local process isolation where needed.

Pinning does not prove downstream behavior. A malicious endpoint can misstate
semantics or change its implementation with the same descriptor.
