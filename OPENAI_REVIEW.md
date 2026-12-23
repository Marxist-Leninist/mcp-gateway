# OpenAI review preparation (not submitted)

The public and private versions of this source may be hosted in repositories.
Publishing on GitHub is not OpenAI submission or approval.

References:
- https://developers.openai.com/plugins/deploy/submission
- https://developers.openai.com/plugins/deploy/app-review
- https://modelcontextprotocol.io/specification/2025-06-18

Implemented local fixed demo: the separate stdio public-demo entry point exposes exactly alpha__lookup and beta__lookup, synthetic-only, with pinned schemas. A public hosted app is not implemented.
The public app must NOT expose arbitrary dynamic downstream servers, user-supplied
commands, credentials, tool dispatcher, or unreviewed tools behind opaque wrappers.
Private connector management is local/admin-only and separately scoped.

Outstanding gates:
1. Implement a separate HTTPS MCP endpoint with reviewed static tool contracts.
2. For any private data/action, implement OAuth 2.1, verified resource/audience,
   per-principal authorization and scopes, no bearer passthrough.
3. Verify actual end-to-end ChatGPT connection and authorized calls, negative
   tests, approval propagation and per-user isolation.
4. Obtain verified publisher identity/domain, privacy policy, terms, support,
   homepage, permitted distribution countries, icon, and any required commerce
   disclosures. These are not yet known or attested.
5. Prepare the actual plugin manifest ZIP using official schema and deployment
   URL; run validation. Do not publish invented URLs. Record a real demo and
   reviewer access using synthetic data; store credentials only in secure
   dashboard fields.
6. Submit the final ZIP and review materials through official OpenAI developer
   submission with required api.apps.write permissions, authenticated verified
   account and actual review-ready build. Publishing requires review approval.

Suggested review cases for the eventual fixed synthetic catalog: successful
lookup of a known record, successful lookup in another namespace, no-match,
correct structured response, independent connector identity; negative: unknown
tool, invalid argument, unavailable/downstream refusal. Five positive and three negative fixed-profile cases are exercised through the actual local MCP stdio demo; the hosted app review cases are still proposals until tested in a deployed app.

`openai-plugin.template.json` is a **non-submittable listing scaffold**, not a verified plugin. It deliberately omits the publisher and four listing URLs, icon references, reviewer metadata and mcp.json because no actual verified hosting endpoint or identity is available. For official packaging rename it to `plugin.json` only after populating verified fields, and create a portable mcp.json pointing to the verified fixed synthetic server. Do not invent a deployed URL or zip an unready plugin for submission.

## OAuth deployment design (not implemented)

For **any** future non-public data or action:
- Separate verified public HTTPS host and resource path; bind to a specific
  resource identifier. Do not put internal connector management on that endpoint.
- Use the official current MCP authorization specification and a trusted
  OAuth 2.1 authorization server. Publish protected-resource metadata and
  discovery. Request only the minimum allowed scopes. Never put a fixed
  service credential into the public manifest or use a shared person-wide token.
- Verify issuer, resource/audience, expiry, signature or introspection result,
  scopes and principal binding; reject invalid/expired/wrong-audience tokens
  before tool listing/call. Do not accept arbitrary URL parameters that select
  credentials, principals, or downstream targets.
- Per-principal policy must authorize the exact named reviewed tool and
  resource. Each downstream receives a distinct appropriately scoped
  credential for that resource; never forward the upstream client's token.
  If a downstream requires consent or additional authorization, surface the
  requirement or fail closed; do not silently grant it or reroute.
- Maintain fixed catalog + reviewed descriptors as a versioned contract.
  A private admin may add connectors only outside the reviewed public profile.
  Changes to the public contract require fresh review.
- Deploy a secure audit/retention policy, bounded requests, isolation, verified
  HTTPS and actual user-level authorization tests before public release.

Configuration **design notes**, not a runnable OAuth configuration or verified
identity: resource-server URL, trusted issuer, expected audience/resource,
allowed scopes per reviewed tool, principal-to-downstream account binding,
secure secret provider and key rotation. Obtain their actual values from the
verified deployment and provider. No public endpoint, public token, redirect URI,
issuer or verified publisher has been invented here.
