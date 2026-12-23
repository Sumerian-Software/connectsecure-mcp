# ConnectSecure MCP Server

[![CI](https://github.com/Sumerian-Software/connectsecure-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Sumerian-Software/connectsecure-mcp/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

An [MCP](https://modelcontextprotocol.io/) server for [ConnectSecure](https://connectsecure.com/). It lets **Claude**, **ChatGPT**, **GitHub Copilot**, **Gemini** or any other MCP client work with your companies, assets, vulnerabilities, compliance results and reports. Every call runs **as the signed-in ConnectSecure user**.

> **Disclaimer:** This is an independent open-source project. It is not affiliated with, endorsed by, or supported by ConnectSecure.

Release history is in [GitHub Releases](https://github.com/Sumerian-Software/connectsecure-mcp/releases). Container images are published as semver tags on [GitHub Container Registry](https://github.com/orgs/Sumerian-Software/packages/container/package/connectsecure-mcp) (`ghcr.io/sumerian-software/connectsecure-mcp:<version>`).

## Highlights

### Sign in as yourself
- **Real per-user sessions:** users sign in with their ConnectSecure email, password and two-factor code, or on ConnectSecure's own pages with SSO or a passkey. ConnectSecure issues them their own token, so their role decides what the assistant can see and do. No shared client id and secret sits behind the tools.
- **No setup in ConnectSecure:** the server signs users in the way the ConnectSecure portal does. You give it your pod URL and company name.
- **API keys only for headless use:** scheduled runners and the alert worker have no one to sign in, so those can use an API key.
- **Limits:** with a password sign-in, the password passes through this server. SSO and passkey sign-ins need one address copied from the portal and pasted back. Read [how sign-in works](docs/SETUP.md#how-sign-in-works) before you deploy it.

### Typed tools for day-to-day vulnerability work
- Companies and risk scores, assets with their software, ports and vulnerabilities, agents, problems across the fleet, CVE details, remediations, pending patches, suppressions, external scans and attack surface, compliance results, jobs and reports.
- An opt-in **actions** toolset: agent scans, external scans, patching and suppression requests. Each action previews first and runs only after explicit confirmation.

### The whole ConnectSecure API, under a policy
- A bundled OpenAPI catalog of all 359 documented ConnectSecure operations. `cs_api_search`, `cs_api_describe`, `cs_api_get` and `cs_api_invoke` reach anything the typed tools don't.
- Every operation has a risk tier. Credentials, integrations, users and settings count as `admin`; patching, bulk changes and deletes are off by default. A read-only switch and allow/deny lists sit on top. See [docs/MCP-SURFACE.md](docs/MCP-SURFACE.md).

### Alert automation
- **Webhook → event inbox:** automation such as n8n or your PSA posts ConnectSecure alerts to the server. MCP clients and scheduled tasks work them as a queue (`cs_events_list` / `claim` / `complete`). ConnectSecure's API has no outbound webhook of its own, so something has to relay the alerts: see [docs/SETUP.md#alert-webhook](docs/SETUP.md#alert-webhook).
- **Triggers:** route alert events, cron schedules or on-demand fires to any external runner as HMAC-signed CloudEvents 1.0 ([docs/triggers.example.json](docs/triggers.example.json)).
- **Claude Code channel:** push new alert events into a running Claude Code session (`--channel`).
- **Approve later:** a model or runner proposes a write (`cs_proposal_create`); a technician approves it from any client that can confirm, and it runs once, as them.
- **Alert worker:** alerts matching your rules are investigated by a model of your choice (any OpenAI-compatible API or Anthropic), read-only, which can propose a fix for a technician to approve.

### Production deployment
- One binary, three modes: desktop **stdio**, **Docker** (HTTP) and **Kubernetes** (Helm; non-root, read-only rootfs, NetworkPolicy).
- OAuth 2.1 with PKCE for MCP clients, dynamic client registration guarded by redirect allowlists or initial access tokens, and encrypted token storage in a file or Redis.
- A read cache (memory or Redis), Prometheus `/metrics`, and secret redaction in every result.

## Documentation

| Guide | What's inside |
|---|---|
| [Usage guide](docs/USAGE-GUIDE.md) | Worked examples: vulnerability triage, company reviews, CVE impact, remediation plans, patching, handoffs and ticket notes |
| [Setup & Deployment](docs/SETUP.md) | Sign-in, stdio, Docker, Helm, alert webhook, configuration reference, troubleshooting |
| [MCP Surface](docs/MCP-SURFACE.md) | Toolsets and tools, actions safety, raw API tiers and policy, prompts, resources |
| [Interop spec](docs/INTEROP-SPEC.md) | For runner authors: trigger deliveries, signature verification, `client_credentials`, runner lifecycle |
| [Updating the API spec](tools/spec/README.md) | Refreshing the OpenAPI catalog when ConnectSecure changes its API |

## Quick setup

| Mode | Command | Sign-in |
|---|---|---|
| Local (stdio) | `dotnet run` (an MCP client starts it) | browser sign-in or `CS_API_KEY` |
| Docker (HTTP) | `docker compose up -d` | browser sign-in |
| Kubernetes | `helm upgrade --install connectsecure-mcp helm/connectsecure-mcp` | browser sign-in |

1. Set `CS_URL` to your pod's API URL and `CS_TENANT` to the company name you type on the portal's sign-in page. From source: `dotnet user-secrets set CS_URL https://pod101.myconnectsecure.com` and `dotnet user-secrets set CS_TENANT your-company`. For Docker and Kubernetes use environment variables. See [docs/SETUP.md#configuration](docs/SETUP.md#configuration).
2. For a shared deployment, run the server over HTTPS, for example at `https://mcp.example.com`.
3. Add `https://mcp.example.com/mcp` to your MCP client as a remote server, then sign in when the client asks.

## Caching

Reads are cached per sign-in session, so one user never sees another user's cached data. `CS_CACHE=memory` (the default) caches in the process. `CS_CACHE=redis` shares the cache across replicas, encrypted.

| Tier | TTL | Default | What it covers |
|---|---|---|---|
| `reference` | 15 min | on | Configuration that rarely changes: compliance types, the list of standard reports, tags, users and settings |
| `list` | 30 s | on | Collections: companies, assets, problems, agents, jobs |
| `entity` | 60 s | off | Single records: a company or an asset |

`CS_CACHE_TIERS` picks the tiers (`reference,list` by default). `CS_CACHE_<TIER>_TTL_SECONDS` changes a TTL.

**Eviction:**
- **Writes:** typed and raw API writes evict what they change, for every session.
- **Alert webhooks:** they evict vulnerability reads, and the reads of the asset they name.
- **Changes made in the ConnectSecure portal, and new scan results:** these show up when the TTL runs out.
- **Manual:** `cs_clear_cache` clears the caller's session.

**Never cached:** report download links and sensitive reads such as credentials.

## Security

- MCP clients never see ConnectSecure tokens: they hold opaque `mcp_…` tokens that rotate, and a refresh token only works for the client it was issued to.
- ConnectSecure credentials are encrypted at rest with ASP.NET DataProtection, and the key ring itself is encrypted with `CS_DPKEY_SECRET` or a certificate (`CS_DPKEY_CERT_FILE`); HTTP mode won't start without one.
- HTTP mode refuses to start with open client registration and no redirect allowlist.
- Tool results redact secret-like fields. Hostnames, software names, service banners and other text that comes from scanned systems are flagged as untrusted data.
- See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Metrics

Set `MCP_METRICS_ENABLED=1` and `MCP_METRICS_TOKEN`, then scrape `/metrics` with `Authorization: Bearer <token>`. The metrics cover sessions, OAuth flows, cache hits and evictions, event inbox counters and trigger deliveries.

## License

ConnectSecure MCP is free software from Sumerian Software, licensed under the [GNU Affero General Public License v3](LICENSE); see [NOTICE](NOTICE). If you modify it and let others use it over a network, you must offer them your modified source. Running it unmodified for your own organisation carries no such obligation.
