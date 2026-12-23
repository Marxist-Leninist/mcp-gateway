# Official personal direct MCP connection route

Sources (checked 23 December 2026):
- https://developers.openai.com/plugins/build/plugins
- https://developers.openai.com/plugins/deploy/connect-chatgpt
- https://developers.openai.com/api/docs/guides/custom-mcp-server
- https://developers.openai.com/plugins/build/auth

For distinct arbitrary compatible MCP services, use the host’s own custom
connection mechanism; do not route around required approvals via a public
unofficial relay. Current docs describe this ChatGPT development flow:

1. Open ChatGPT Plugins, plus button, Add custom MCP server (where available
   under the current account/workspace and admin policies).
2. Enter a recognizable name and the exact intended HTTPS MCP endpoint.
   For private/firewalled deployments, use the official Secure MCP Tunnel
   option only if supported by the user's product/workspace; it connects to
   the user's own private server, not arbitrary OpenAI-provided compute.
3. Set the actual supported authentication method. Use the verified OAuth
   provider's consent and scopes; do not send credentials to the wrong
   endpoint or substitute fixed tokens for real user consent. OAuth
   compatibility is provider-dependent. Follow the actual UI and official
   authentication requirements.
4. Review the risk notice, inspect the visible tools, and choose permissions
   in the host. Explicit user authorization and workspace policies remain
   authoritative. Enable only tools within scope; mandatory host prompts
   are not overridden by selecting a local registry preference.
5. Confirm creation of the actual connection and inspect its genuine
   capabilities and approval behavior through the host; repeat only for
   separately authorized endpoints. Removing local metadata does not
   remove those connections.
6. For any development plugin or skill packaging, use the actual technical
   connection ID returned by the host as the official development flow
   describes, and preserve entity ownership. This add-on does not create
   duplicate private plugins or submit actual apps.

The offline registry prepares explicit connection metadata and confirms
syntax. Local synthetic TLS test exercised two independent standard MCP
client connections with separate credentials and two configured private
gateway calls. This demonstrates actual SDK transport/configuration behavior,
not that this account's ChatGPT UI, OAuth provider, template eligibility or
every remote server has been connected or reviewed.

Official remote MCP custom connection availability, OAuth auth methods and
permissions can differ by product and workspace. Public submitted plugins
cannot package API keys, fixed bearer tokens or nonempty server headers.
Use actual provider-supported auth and the host's settings, not a
workaround. If a host denies a connection or tool, stop and resolve via the
appropriate authorized route.
