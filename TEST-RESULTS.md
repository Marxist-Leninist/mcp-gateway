# Local qualification: 0.1.1

Python 3.12.16, MCP Python SDK 1.29.0, httpx 0.28.1, jsonschema 4.26.0,
certifi 2026.10.19, Starlette 1.6.0, uvicorn 0.52.1.

Three final test groups passed on the same release source:

| Test module | Count | Wall time |
| --- | ---: | ---: |
| test_gateway | 13/13 | 43.767 s |
| test_https | 8/8 | 26.738 s |
| test_consent | 1/1 | 7.323 s |
| Total | 22/22 | 77.828 s |

Commands: python -m unittest -v test_gateway; python -m unittest -v test_https;
python -m unittest -v test_consent. The local test suite requires OpenSSL.

## Real MCP stdio routing

Actual SDK negotiations, lists and calls through two independently launched
synthetic MCP servers: correct connector labels, preserved schemas, invalid
input, unreviewed/mutation routes, drift, duplicates, a downstream refusal.
Configuration and contract tests cover insecure URLs, credential-variable
reuse, unknown fields, blocked external schema references and unsupported UI
metadata.

## Real loopback HTTPS Streamable HTTP

Temporary, unique test CA and leaf TLS certificate; short-lived loopback-only
listener, two MCP paths, independent synthetic authorization tokens. Three
valid tool calls through the actual SDK were counted at the downstream RPC
entry point. Invalid arguments caused no extra tools/call dispatch.

Each recorded downstream request had the correct path's token, no unrelated
host credential. Wrong-hostname and unknown-CA handshakes failed before any
HTTP request, even with the test CA in SSL_CERT_FILE. A bogus proxy was ignored.
The redirect destination received no requests. A missing token produced zero
requests; a rejected token produced exactly one request, no fallback or retry.

The fixture is synthetic, generated ephemeral keys are removed by the test
harness, and no external HTTPS connector or production credential was used.
Negative TLS tests can emit connection-reset diagnostics as expected.

## Fixed synthetic public-demo profile

Actual MCP client -> separate fixed public-demo entry point -> two synthetic
child MCP servers. Exactly alpha__lookup and beta__lookup are exposed. Five
positive and three negative cases passed: known/absent catalog items, correct
namespaced results, invalid type, unexpected argument, unconfigured tool.

## Real synthetic consent interaction

Positive control: direct MCP test client asserted explicit synthetic approval to
a real downstream elicitation, then read a known synthetic record.

Gateway negative: the same pinned tool required consent, but the gateway does
not support forwarding that interaction, did not fabricate an approval, returned
an error, and did not return the protected synthetic record. The host's synthetic
approval callback was not invoked by the gateway.

## Boundaries

No production listener, live external service, authenticated remote OAuth,
GitHub publication or actual OpenAI review was tested. Public hosting and OAuth
are design/checklist gaps; the source archive is not a submission-ready ZIP.
