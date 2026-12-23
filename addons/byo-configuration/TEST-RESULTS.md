# BYO configuration add-on qualification

Exact recovered Gateway 0.2.0-rc.1 base source archive SHA256
12f2cd68006058dc05c42f84b502c4d664c4fc13dc7ff8041fd58a6fb807dbf6.
Original published v0.1.1 source remains unchanged.

Final local command: MCP_TEST_PORTABLE_SCHEMA=/tmp/mcp-gateway-agent-mcp-schema.json
python -m unittest -v test_connection_registry

9/9 passed in 9.843 seconds. Python 3.12.16, MCP SDK 1.29.0.
The test module is included; place the add-on files inside a recovered copy of
the base Gateway source (which includes its synthetic TLS fixtures), install
its hosted/test dependencies, and run tests. The CLI itself is standalone
standard library POSIX code.

## Local configuration results

- Actual CLI add/pin/export then base Gateway config parsed successfully.
- Two owner-only registry files stayed separately scoped. File mode 0600,
  directory mode 0700, rejected symlink and world-readable metadata.
  Duplicate ID refused; changed fingerprint required explicit replacement.
- URL syntax refused embedded credentials, query/fragment even if empty,
  non-HTTPS schemes, unsafe literal addresses, noncanonical numeric
  addresses, ambiguous encoded paths, unexpected local names and remote
  loopback. Owner-selected private-network scope allows explicit local TLS
  destinations except unsafe link-local/multicast/reserved forms.
  Registry does not resolve DNS or make any network requests.
- Direct plan and portable mcp.json exported only endpoint metadata, no
  credential variable or approval settings. Private Gateway export includes
  credential variable names only, demands reviewed tool hashes, rejects
  missing protected credential configuration and duplicate token variable.

## Actual synthetic TLS data path

Two independently selected direct SDK connections (alpha/beta), then two
reviewed private Gateway calls using exported configs, each reached the
expected catalog using its separate synthetic TLS authorization credential.
Exactly 4 tools/call dispatches were counted. Unknown/unreviewed route
refused; no unexpected credential use. No external endpoint or real
auth token contacted, and no actual ChatGPT app registration.

## Template/schema test

Official generic Agent Plugins 1.0.0 MCP schema retrieved via public
schema endpoint, parsed/re-serialized local copy SHA256
9f06ed166b570e4868eb51de0afd413409d9edac166706f7046e1c5d701e1c0e.
Portable direct mcp.json validated. The documented OpenAI-specific template
extension is not declared in that generic schema, so raw schema rejects
extensions; the core (after removing OpenAI extension) passes and local
conservative same-service template semantic checker passes. These are
not official Portal import/eligibility results. Template test rejects
arbitrary host templates, wrong path, insecure scheme and multiple server
entries under our deliberately narrow profile. Fetch the current official
schema from https://agent-plugins.org/schemas/1.0.0/mcp.schema.json into an
authorized local temporary file for re-running the optional schema test;
set MCP_TEST_PORTABLE_SCHEMA to its path.

No public deployment, template activation, official review, new GitHub
release, credentials, transaction or payment occurred.

## Experimental branch compatibility check

The same nine tests passed again in 3.649 seconds against the exact existing
v0.1.1 Gateway base source (archive SHA256
012a91b6c59b6c844b4fe53895ff63f5c662513b4e2596e1aa0777ba0136568e).
This branch adds only files in addons/byo-configuration; existing gateway
runtime and public/private main branches are not changed.

To repeat the tests in this branch, from repository root:

```sh
cd addons/byo-configuration
PYTHONPATH=../.. MCP_TEST_PORTABLE_SCHEMA=/path/to/verified/mcp.schema.json \
  python -m unittest -v test_connection_registry
```

Install the base project's test dependencies and OpenSSL first. The optional
raw portable schema check is skipped if its file path is not provided.
