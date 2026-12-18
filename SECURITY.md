# Security policy

`fastmcp-apikey-oauth` is specified to keep upstream API keys out of MCP client configuration. The threat model and the requirements are in [docs/spec/03-security-model.md](docs/spec/03-security-model.md).

## Reporting a vulnerability

Report vulnerabilities through GitHub private vulnerability reporting on [cargom98/fastmcp-apikey-oauth](https://github.com/cargom98/fastmcp-apikey-oauth). Do not open a public issue for an unfixed vulnerability, and do not include a live API key in the report.

Phase 1 has a runtime in the repository and no PyPI release. A report against the spec or that runtime is useful when a requirement would ship an unsafe default (for example logging the key, skipping PKCE, or storing the key in token claims).

## Scope

In scope:

- The browser form, CSRF, redirect validation, and token wrapping described in the specs.
- Any implementation that lands from [docs/roadmap.md](docs/roadmap.md).
- Documentation that tells operators to put an API key in `mcp.json` or to forward the MCP access token upstream.

Out of scope:

- The upstream API's own key-management bugs.
- Whether a given IDE encrypts the OAuth token it stores. The client matrix records only what that vendor documents. Kiro's documented client-secret file is not encrypted. Claude Desktop's managed-MCP docs say device tokens use OS secure storage. Other clients are unverified until their docs or an end-to-end test say otherwise.
- A user who pastes an API key into the wrong browser origin after ignoring the redirect host on the form.

## Supported surface

Until a PyPI release, the supported surface is the specification and the Phase 1 package on `main`, plus open pull requests that change them. There are no released versions to patch yet.
