# MCP Gateway BYO configuration add-on (0.1.0 candidate)

A local, offline helper for people who self-host or connect to their own MCP
services. It records each user's chosen endpoint and reviewed tool contracts
on their own POSIX account. No shared hosted registry, proxy, automatic app
installation, network probing, OAuth issuance, secret storage or payment
processing is included.

## Three distinct products/connection paths

1. **Local/private Gateway:** people choose their own compatible services,
   authenticate separately, inspect the actual tool catalog, review exact
   contracts and pin allowed tools. This add-on exports an explicit HTTPS
   configuration for the existing private Gateway (v0.1.1/hosted RC family).
   The current Gateway forwards reviewed read-only, non-destructive tools
   only; unsupported downstream consent fails closed. Do not represent
   unsupported tools as approved or use the Gateway to avoid required
   host/vendor approvals.
2. **Personal direct connections:** register each compatible endpoint with
   the host's supported custom MCP setup. The host handles connections,
   permissions and authorization. The add-on exports endpoint metadata and
   a manual setup plan, not automatic installation or authorization. This
   path is the appropriate way to use arbitrary distinct services without
   representing them as a reviewed public app.
3. **Public inspector:** fixed standalone MCP contract lint, comparison and
   argument-validation utility in the separate hosted RC. It is not the
   private gateway and cannot add/connect/dispatch arbitrary third-party
   tools. A future same-service customer deployment template may be
   possible only under OpenAI's documented eligibility and review process.

## Use

Python 3.11+, POSIX (current tested Linux). This standalone helper uses the
standard library. Run `python connection_registry.py --help`. See
BYO-LOCAL-SETUP.md for exact commands, direct connection instructions and
approved-tool export workflow.

The local file is under the invoking OS account, mode 0600 in a mode 0700
directory, with lock/atomic writes and owner/symlink checks. Only connection
IDs, HTTPS URLs, scope, auth hints, optional CA path/credential variable
name and reviewed tool fingerprints are saved; never an actual token.

The helper does not perform DNS resolution, open URLs or call servers.
Its URL syntax restrictions are a hygiene gate, not complete SSRF protection.
Actual user-configured connections require trusted service ownership,
secure host authorization, egress restrictions and relevant approvals.
Never expose the local registry as a public network service.

## Status

Nine new tests passed against the exact existing RC gateway source and
local synthetic TLS servers. No actual ChatGPT app registration, customers,
remote third-party endpoint, public deployment, payment integration or
OpenAI review was performed. Existing public/private GitHub repositories and
the verified RC source archive remain unchanged. This package is not an
OpenAI submission ZIP.

## Experimental branch layout

This directory is additive to the existing v0.1.1 Gateway base. For the
nine add-on tests, run from this directory with PYTHONPATH=../.. and the
optional verified portable schema path. See TEST-RESULTS.md. Original
gateway runtime files are not modified; no main branch or public app
contract update is implied by this experimental branch.
