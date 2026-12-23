# Conditional OpenAI plugin URL-template investigation

Official evidence: https://developers.openai.com/plugins/build/plugins#package-plugin-templates
(current 23 December 2026); https://developers.openai.com/plugins/deploy/submission ;
https://agent-plugins.org/schemas/1.0.0/mcp.schema.json .

OpenAI documents a template format permitting each customer or eligible
workspace admin to supply the actual endpoint when activating the template.
Important limits: restricted availability to developers with an existing
trusted OpenAI relationship; one remote MCP declaration; alternative HTTPS
URL patterns for installations of the **same service**; OAuth configured or
discovered for each actual instance. Endpoint/auth edits apply to that
instance; universal skills and listing are template-controlled.

The documented extension is server-specific:
`mcpServers.<name>.extensions.com.openai.urlTemplates` (nonempty distinct HTTPS
patterns with named placeholders). Auth is explicitly OAuth. The ordinary
`url` is a concrete illustrative matching example. Setup guide fields are
optional and must be actual HTTPS docs if supplied. OpenAI documents that the
example endpoint alone isn't connected during template review, but actual
customer endpoint authentication still needs to work.

`mcp.same-service-template-DRAFT.json` is a **syntax illustration only**,
restricted by our conservative local checker to exactly one reserved
example domain suffix and fixed private service path. It is not a verified
offering, genuine authority/domain, real App or Portal submission. It uses a
named deployment host label, not an arbitrary authority or wildcard. The
client mode/issuer/discovered endpoints depend on the actual approved OAuth
provider, not invented in this draft. Choose verified settings after eligibility
and customer deployment requirements are confirmed. Any private profile used
with a future approved template must have an agreed review-compatible
catalog and scope; user-added unreviewed third-party dispatch cannot be
misrepresented as that public reviewed catalog.

## Important schema distinction

The currently retrieved generic Agent Plugins 1.0.0 MCP JSON schema declares
only type, url and headers on a streamable-http server and disallows unknown
properties. It therefore accepts the template's *portable core* but rejects
the OpenAI-specific extensions object. OpenAI's own package documentation
expressly specifies that extension. We tested the generic schema and our
narrow conservative semantic checker independently. This does not establish
that OpenAI's Portal accepted an actual package or that the intended publisher
is entitled to template creation. Fetch schema directly from official origin
and check the actual OpenAI importer when eligible; do not claim the generic
validator validates the extensions.

## Concrete next action

Confirm whether the intended verified publisher has
access to the official trusted-developer template workflow and whether the
exact fixed Gateway service deployment formats can be accepted. No public
template has been submitted and no developer entitlement has been inferred.
In the meantime the local/private self-hosted Gateway and personal direct
custom MCP connections provide a transparent, supported direction. Keep the
public inspector's reviewed fixed utility separate. Do not try arbitrary
host templates or disguised pass-through layers to override review boundaries.

Template-related official prerequisites also include public directory listing,
identity, policies, genuine review setup and legal attestations. Use no
invented URLs or actual credentials in packaging.
