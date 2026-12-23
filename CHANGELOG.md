# Changelog

All notable changes to this project are documented here. Version numbers match [GitHub Releases](https://github.com/Sumerian-Software/connectsecure-mcp/releases) and GitHub Container Registry semver tags (`ghcr.io/sumerian-software/connectsecure-mcp:<version>`).

## [Unreleased]

## [0.1.0-alpha.1] - 2026-12-23

### Added
- MCP server for ConnectSecure over stdio and Streamable HTTP, with a Helm chart and a container image.
- Sign-in as a ConnectSecure user (email, password and two-factor code, or SSO and passkeys through the ConnectSecure portal) with encrypted token storage, and renewal where ConnectSecure allows it. API keys work for stdio, headless runners and the alert worker.
- Typed tools for companies, assets, vulnerabilities, compliance, jobs and reports, and an opt-in `actions` toolset for scans, patching and suppression requests.
- Raw API tools over a catalog of all 359 documented operations, with risk tiers, a write policy and confirmation tokens.
- Event inbox, triggers, a Claude Code channel, proposals and the alert worker.
