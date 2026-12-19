# Contributing

Phase 1 lives in `src/fastmcp_apikey_oauth/`. Later work follows [docs/roadmap.md](docs/roadmap.md). Pull requests that add production code need a roadmap phase to point at, and tests for the behavior they add.

## Spec changes

- Keep the README, architecture note, the three specs, the client matrix, and the roadmap in agreement. A default that moves in one file moves in the others.
- Protocol requirements cite the MCP authorization spec version they came from (currently 2026-07-28) or the RFC. SDK behavior cites the `mcp` or `fastmcp` version it was read against.
- Client behavior cites the vendor page. If a page does not say where tokens are stored, or which redirect URI Dynamic Client Registration uses, the matrix cell stays **TBD / needs E2E verification**. Do not invent file paths, keychain claims, or bug numbers.
- Kiro's `~/.kiro/secrets.json` note is only what Kiro documents for the OAuth client secret (the file is not encrypted). Access-token and refresh-token locations come from issue reports and stay labeled that way.
- The library removes API keys from MCP config. It does not replace scoped upstream OAuth. Do not describe it as doing so.

## Implementation changes (once a phase starts)

- The shared core owns codes, CSRF, redirect checks, and token wrapping. Adapters stay thin.
- Tests must show the API key is absent from logs, from `AccessToken.claims`, and from the query string.
- A GUI end-to-end run records the client name and version. A skipped client is reported as skipped.

## Reporting bugs

Use GitHub issues for spec gaps and for implementation bugs that are not vulnerabilities. Security reports go through [SECURITY.md](SECURITY.md), not a public issue.

## Releasing

PyPI packaging, Trusted Publishing setup, and GitHub Release steps are in [docs/releasing.md](docs/releasing.md). The package is published at https://pypi.org/project/fastmcp-apikey-oauth/.
