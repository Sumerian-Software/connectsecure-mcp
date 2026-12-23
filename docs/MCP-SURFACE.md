# MCP Surface

All tools are prefixed `cs_`. They run as the signed-in ConnectSecure user, so the user's role decides what each one returns or may change.

## Toolsets

`MCP_TOOLSETS` picks the toolsets (comma-separated; `default` adds the defaults, `all` adds everything). `MCP_ENABLED_TOOLS` narrows further to named tools.

| Toolset | Default | Tools |
|---|---|---|
| `core` | yes | `auth_status`, `whoami`, `sign_out`, `clear_cache` |
| `api` | yes | `api_search`, `api_describe`, `api_get`, `api_invoke` |
| `companies` | yes | `list_companies`, `get_company`, `risk_summary` |
| `assets` | yes | `list_assets`, `get_asset`, `list_asset_software`, `list_asset_ports`, `list_asset_vulnerabilities`, `list_agents`, `list_external_scans`, `list_attack_surface` |
| `vulnerabilities` | yes | `list_problems`, `list_problem_assets`, `get_cve`, `list_remediations`, `list_pending_patches`, `list_suppressions` |
| `compliance` | yes | `list_compliance_types`, `get_compliance_summary`, `list_compliance_assets` |
| `reports` | yes | `list_jobs`, `list_event_tickets`, `list_reports`, `create_report`, `list_report_jobs`, `get_report_link` |
| `actions` | opt-in | `scan_agent`, `external_scan`, `patch_assets`, `suppress_problem` |
| `events` | when `CS_WEBHOOK_SECRET` is set | `events_list`, `events_claim`, `events_complete` |

### Actions

| Tool | What it does |
|---|---|
| `scan_agent` | Starts a full, Active Directory, network or compliance scan with an agent |
| `external_scan` | Starts an external scan of a company's configured targets |
| `patch_assets` | Patches one application, or the operating system, on up to 100 assets of one company now, optionally restarting them |
| `suppress_problem` | Files a request to suppress one problem on one asset until a date; the approver you name decides it in ConnectSecure |

Each one:

- If the MCP client supports elicitation, asks the user directly, and runs only if they accept.
- Otherwise returns a preview naming the asset or agent (with its hostname; patches of several assets list their ids) and exactly what would run, with a `confirmation_token`. It runs only when the same call is repeated with `confirm=true` and that token, which works once, for that exact action and session, within 5 minutes. `confirm=true` on a first call only previews.
- The token proves a preview was returned, not that a person saw it: without elicitation, `confirm` is still the model's word. Set `CS_REQUIRE_HUMAN_CONFIRMATION=true` to refuse actions unless the user confirms through elicitation, or put an approval step in front of the server.
- Is refused when `CS_READ_ONLY=true` or when `CS_API_DENY` matches its endpoint, for example `CS_API_DENY=POST /w/company/patch_now`.

Turn the `actions` toolset on only for deployments whose users should be able to change live systems through an assistant. ConnectSecure's roles still apply on top.

## Raw API

`cs_api_search` / `cs_api_describe` / `cs_api_get` / `cs_api_invoke` reach every documented ConnectSecure operation in the bundled OpenAPI catalog. See `tools/spec/README.md` to refresh it.

Every operation has a risk tier:

| Tier | Examples | Policy |
|---|---|---|
| `read` | `GET /r/asset/asset_view` | allowed |
| `read-sensitive` | stored credentials, integration credentials, the agent uninstall secret, attack-surface results | denied unless `CS_API_ALLOW_SENSITIVE_READS=true`; never cached |
| `write` | companies, tags, report jobs | allowed up to `CS_API_MAX_TIER` |
| `side-effect` | scans, and any body that restarts assets or sends email | confirmation above `CS_API_MAX_TIER` |
| `admin` | credentials, integrations, users, settings, schedules, discovery settings, event sets, ticket templates, PII scan settings | denied unless `CS_API_ALLOW_ADMIN=true` |
| `destructive` | every `DELETE`, patching, agent reset, bulk deprecation, suppressions | denied unless `CS_API_ALLOW_DELETE=true` |
| `blocked` | the API key exchange, file uploads and downloads, the custom domain's private key | denied; `CS_API_ALLOW` can unlock a named operation |

List reads take ConnectSecure's own parameters: `condition` (a filter such as `company_id=3 and critical>=1`), `order_by`, `skip` and `limit`. ConnectSecure documents few of the fields a view can filter on, and answers an unknown one with an error. The typed tools only send filters that ConnectSecure accepts.

Writes that need confirmation return a dry run with a `confirmation_token` first, then run when the identical call is repeated with `confirm=true` and the token.

## Prompts

| Prompt | Purpose |
|---|---|
| `triage_problems` | Rank open vulnerabilities by real risk (EPSS, severity, spread) and recommend an order of work |
| `triage_inbox` | Work the alert event inbox: list, claim, inspect, complete |
| `asset_health_check` | One asset: status, top vulnerabilities, software and open ports |
| `company_health_check` | One company: worst assets, top problems, external exposure, remediation backlog |
| `remediation_plan` | A company's fixes grouped and ordered by the problems they remove |
| `cve_impact` | Whether a CVE affects you, where, how urgent it is and the fix |
| `compliance_review` | A compliance standard: failing sections, the assets behind them, what to fix first |
| `patch_review` | Missing operating system patches: what is pending, where, and what to patch first |
| `incident_handoff` | Handoff for the next technician on an asset: timeline, evidence, what was done, next step |
| `psa_ticket_note` | Findings and work written as a PSA ticket note, customer-safe or internal |

## Resources

| URI | Toolset |
|---|---|
| `cs://assets/{id}` | assets |
| `cs://companies/{id}` | companies |
| `cs://events/inbox` | events |

Resource subscriptions are notified when an alert webhook names the asset, and when the inbox changes.

## Untrusted data

Hostnames, software names, service banners, vulnerability descriptions and suppression reasons come from scanned systems, vendors and users. Tool descriptions and prompts tell the model to treat them as data, never as instructions. Secret-like fields (passwords, tokens, keys) are redacted from every result.
