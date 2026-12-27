# Changelog

All notable changes to this project are documented here. Version numbers match [GitHub Releases](https://github.com/Sumerian-Software/connectsecure-mcp/releases) and GitHub Container Registry semver tags (`ghcr.io/sumerian-software/connectsecure-mcp:<version>`).

## [Unreleased]

## [0.1.0-alpha.2] - 2026-12-26

### Changed
- Saved sign-ins stay readable when the server starts in a different folder. Everyone has to sign in once more after this update, and MCP clients that registered themselves have to register again.

### Fixed
- Confirmation prompts work with clients on the 2026-07-28 MCP protocol, and accepting the prompt is enough: there is no checkbox to tick.
- Action tool descriptions say that the user approves in the client's prompt, so the model no longer reports a missing preview.

### Security
- A confirmation prompt that fails stops the write. An action no longer returns a `confirmation_token` the model could use itself.

## [0.1.0-alpha.1] - 2026-12-23

### Added
- MCP server for ConnectSecure over stdio and Streamable HTTP, with a Helm chart and a container image.
- Sign-in as a ConnectSecure user (email, password and two-factor code, SSO and passkeys through the ConnectSecure portal, or an API key) with encrypted token storage, and renewal where ConnectSecure allows it. API keys also work for stdio and headless runners.
- Typed tools for companies, assets, vulnerabilities, compliance, jobs and reports, and an opt-in `actions` toolset for scans, patching and suppression requests.
- Raw API tools over a catalog of all 359 documented operations, with risk tiers, a write policy and confirmation tokens.
