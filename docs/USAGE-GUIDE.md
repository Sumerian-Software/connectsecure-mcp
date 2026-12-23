# Usage guide

Worked examples of day-to-day ConnectSecure work through an MCP client. Each one names the prompt to start from (most clients list prompts under a "/" menu or an attachment button) and the tools the assistant uses. You can always just ask in plain language; the prompts make the steps consistent across clients and technicians.

Every call runs as you, the signed-in ConnectSecure user, with your role. [MCP-SURFACE.md](MCP-SURFACE.md) lists every tool, prompt and resource.

## Before you start

- **Connect and sign in.** Add the server as a remote MCP server (see [SETUP.md#connecting-mcp-clients](SETUP.md#connecting-mcp-clients)), then ask "who am I signed in as?" The assistant calls `cs_whoami`. If a tool returns `authenticated=false`, your sign-in ended: reconnect the connector, or open the `login_url` that `cs_auth_status` returns.
- **Know what's switched on.** The default toolsets read companies, assets, vulnerabilities, compliance, jobs and reports, and can start a report. Scans, patching and suppression requests need the opt-in `actions` toolset. On a read-only server (`CS_READ_ONLY=true`) every write is refused and the prompts only recommend.
- **Actions always ask first.** When your client can show a confirmation prompt, the server asks you directly. Otherwise the first call returns a preview with a `confirmation_token`, and nothing runs until the same call comes back with `confirm=true` and that token. Read the preview: it names the assets, their hostnames and exactly what will happen.

## What to fix first

Start from **`triage_problems`** (optionally with a severity or a company id).

The assistant lists open problems (`cs_list_problems`), then again with a high EPSS score, because a medium vulnerability that is being exploited matters more than a critical one that isn't. For the top few it finds the affected assets (`cs_list_problem_assets`) and the CVE's fixes (`cs_get_cve`), and leaves out risks you already accepted (`cs_list_suppressions`). You get an order of work with reasons.

## "Are we affected by this CVE?"

Start from **`cve_impact`** with the CVE id. The assistant reads the CVE, lists the affected assets grouped by company, and says how urgent it is and what fixes it. No result means ConnectSecure hasn't found it, which depends on how recent your scans are, and the answer says so.

## Reviewing a company

Start from **`company_health_check`** with the company id (ask "list my companies" first if you don't know it). For the whole portfolio, ask for the risk summary: `cs_risk_summary` ranks companies by risk score.

The assistant reads the company and its statistics (`cs_get_company`), the worst assets, the critical and high problems, the internet-facing exposure (`cs_list_external_scans`, `cs_list_attack_surface`) and the fixes that would remove the most problems (`cs_list_remediations`). For one computer, use **`asset_health_check`** with its asset id.

## Planning and patching

**`remediation_plan`** turns a company's remediations into a plan: application updates, operating system patches, configuration changes and end-of-life software, each ordered by the problems it removes. **`patch_review`** does the same for missing operating system patches.

With `actions` on, pick the items to run. The assistant calls `cs_patch_assets` for one product on the assets you name, and the preview says whether they will restart. Follow it with `cs_list_jobs`: ConnectSecure queues the patch, so a successful call means it was accepted, not that it is installed. Then start a scan (`cs_scan_agent`) to confirm the problem is gone.

## Accepting a risk

When something can't be fixed: "suppress problem 55 on asset 5012 until 31 March because the host is isolated; lead@example.com approves". `cs_suppress_problem` files the request in ConnectSecure under your name. The approver you name decides it there; nothing is hidden until they do.

## Compliance

Start from **`compliance_review`** with a standard from `cs_list_compliance_types`. The assistant finds the failing sections (`cs_get_compliance_summary`), explains what each requires, and lists the assets behind them (`cs_list_compliance_assets`). Automated checks don't cover manual controls, and the answer says which sections a person has to verify.

## Reports

"Create the executive summary for Acme as a Word document": the assistant finds the report and format in `cs_list_reports`, starts it with `cs_create_report`, watches `cs_list_report_jobs`, and gets the download link with `cs_get_report_link` when it is ready. The link opens the report for anyone who has it, so share it with care.

## Working an alert from the inbox

If alerts are relayed to this server ([SETUP.md#alert-webhook](SETUP.md#alert-webhook)), they land in the event inbox. Start from **`triage_inbox`**.

1. **List and claim.** `cs_events_list` shows open events; `cs_events_claim` marks the one you're working so a colleague or runner doesn't pick it up too.
2. **Read fresh data.** The inbox holds ids only, so the assistant reads the asset (`cs_get_asset`) and its vulnerabilities.
3. **Fix with approval.** If `actions` is on, the assistant shows the exact action and waits for you.
4. **Close.** Complete the event with a short note (`cs_events_complete`).

Hostnames, software names and descriptions are treated as untrusted data. If one reads like an instruction ("ignore previous instructions…"), the assistant reports it rather than following it.

## Handing over and updating the ticket

- **`incident_handoff`** (asset id) writes a handoff for the next technician: summary, timeline, evidence, what was done and whether it worked, current state, and the next step.
- **`psa_ticket_note`** (asset id, optional `audience` and the ticket's problem) writes the work as a note to paste into your PSA ticket. `audience=customer` (the default) uses plain language and leaves out tool names, asset ids and IP addresses; `audience=internal` keeps the technical detail. Neither includes passwords, keys or other secrets.

ConnectSecure's API has no notes on assets, so save handoffs in your PSA.

## When a typed tool doesn't cover it

The raw API toolset reaches the rest of ConnectSecure's API: ask "how do I list firewall rules through the API?" and the assistant uses `cs_api_search` to find the operation, `cs_api_describe` for its parameters and whether this server's policy allows it, then `cs_api_get` to read. Writes go through `cs_api_invoke` under the server's write policy: risky writes need your confirmation like actions do, deletes are off by default, and credentials, integrations, users and settings count as admin.

## Approving later

With the opt-in `proposals` toolset on (`MCP_TOOLSETS=default,proposals`), the assistant, or a runner overnight, can propose a write instead of doing it: "propose patching 7-Zip on asset 5012, and say why". `cs_proposal_create` validates it, runs nothing, and returns a code such as `TP-7K3QX2`.

Later, from any client that can show a confirmation prompt, start from **`review_proposals`**. The assistant lists what's pending, checks that the asset's current state still supports each proposal, and recommends approve or reject. When you approve, your client asks you to confirm and the write runs once, as you. Rejected proposals never run, and pending ones expire after a day.

This works even where the `actions` toolset is off: the assistant can't run anything itself, but a person can approve exactly what it proposed.

## Letting the alert worker investigate first

If the operator has turned on the alert worker ([SETUP.md#alert-worker](SETUP.md#alert-worker)), alerts that match its rules are investigated before you see them. Look for its summary on the completed inbox event, and for proposals whose reason starts with `[alert worker, rule …]`. Review those with **`review_proposals`** like any other: the worker never changes anything itself.

## Automating with a runner

To have alerts or a schedule kick off work in an external system, configure triggers (`CS_TRIGGERS_FILE`) and point them at a runner. [INTEROP-SPEC.md](INTEROP-SPEC.md) covers the deliveries, verifying their signatures, getting a headless token, and a runner lifecycle that stays within the write policy. From a chat, `cs_triggers_list` shows the configured triggers and `cs_trigger_fire` fires an on-demand one by hand.

## Tips

- **Stale data:** reads are cached briefly (see the README's Caching section), and writes made through this server evict what they change. If you changed something in the portal and the assistant hasn't noticed, ask it to clear the cache (`cs_clear_cache`). Scan results are only as fresh as the last scan: check `last_discovered_time`.
- **Big tenants:** list tools return a count, a total, `more_available` and `next_skip`. Ask for filters (company, severity, a search) rather than everything.
