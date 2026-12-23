# Setup & Deployment Guide

- [How sign-in works](#how-sign-in-works)
- [Troubleshooting sign-in](#troubleshooting-sign-in)
- [Local (stdio)](#local-stdio)
- [Docker (HTTP)](#docker-http)
- [Kubernetes (Helm)](#kubernetes-helm)
- [Connecting MCP clients](#connecting-mcp-clients)
- [Alert webhook](#alert-webhook)
- [Headless callers (client_credentials)](#headless-callers-client_credentials)
- [Alert worker](#alert-worker)
- [Configuration](#configuration)
- [Configuration reference](#configuration-reference)

## How sign-in works

Every MCP call runs as a real ConnectSecure user, with that user's role. No shared API key sits behind the MCP tools.

1. The MCP client (Claude, VS Code, ChatGPT, …) runs OAuth 2.1 with PKCE against this server (`/authorize`, `/token`, dynamic client registration on `/register`).
2. `/authorize` sends the browser to this server's sign-in page, which offers two ways in: the user's ConnectSecure **email, password and two-factor code**, or **Sign in at ConnectSecure** for SSO, passkeys and security keys ([below](#sso-passkeys-and-security-keys)).
3. For a password, the server signs the user in at ConnectSecure's identity provider the way the ConnectSecure portal does: it looks up the tenant's public client, starts an authorization code flow with PKCE, fills in the provider's login pages, and exchanges the code for tokens.
4. The server keeps the user's ID token and refresh token, encrypted at rest, and never stores the password or the two-factor code. The MCP client only gets an opaque `mcp_…` token.
5. The ID token lasts about 12 hours, and **so does the sign-in** unless ConnectSecure lets your tenant renew it. The server tries to renew with the refresh token; some tenants aren't allowed to ("ConnectSecure doesn't let this tenant renew sign-ins" in the log). When the token can't be renewed, or `MCP_SESSION_MAX_AGE_DAYS` passes, the MCP client is sent through sign-in again.

### SSO, passkeys and security keys

ConnectSecure only returns a sign-in to its own portal, so the user carries the result across:

1. On the sign-in page, choose **Sign in at ConnectSecure**.
2. Choose **Open portal** and sign in there, unless you already are. A signed-out portal drops the code in the next step.
3. Choose **Get code**. The portal opens again with `#code=…` at the end of its address.
4. Copy that whole address, paste it into the sign-in page and choose **Sign in**.

The code works once, and only with the secret this server made for that sign-in. The password never reaches this server.

### What to know before you deploy it

- **Passwords pass through this server**, unless the user chooses **Sign in at ConnectSecure**. ConnectSecure only lets its own portal receive a sign-in, so this server can't hand users to ConnectSecure's login page and get them back. Run it only where you'd trust it with those credentials, over HTTPS.
- **One tenant per server.** `CS_TENANT` fixes the company. The sign-in page doesn't ask for it, and an account without a role in that tenant is refused.
- **SSO, passkeys and security keys** work only through **Sign in at ConnectSecure**. An account still being set up (a new password, two-factor not finished) has to sign in to the portal once first.
- **It follows ConnectSecure's login pages.** They aren't a published interface. If ConnectSecure changes them, password sign-in stops with "ConnectSecure showed a sign-in page this server doesn't recognise" until this server is updated.
- **Lockout.** Five failed sign-ins for one email within 15 minutes block that email on this server, and ConnectSecure's own throttling applies too.

## Troubleshooting sign-in

| Message | Fix |
|---|---|
| "ConnectSecure doesn't know this server's tenant" | Set `CS_TENANT` to the company name exactly as you type it on the portal's sign-in page |
| "This tenant is on pod…, but CS_URL points at …" | Set `CS_URL` to the pod the message names, for example `https://pod101.myconnectsecure.com` |
| "This account has no role in the ConnectSecure tenant" | The user belongs to another tenant, or needs a role in this one |
| "This account signs in through an external identity provider (SSO)" | Choose **Sign in at ConnectSecure** on the sign-in page |
| "That address has no sign-in code" | The portal wasn't signed in yet, so it dropped the code. Sign in to the portal, then choose **Get code** again |
| "ConnectSecure wants this account to finish its setup" | Sign in to the ConnectSecure portal once, then try again |
| "ConnectSecure is throttling sign-in attempts" | Wait a minute |
| "ConnectSecure didn't answer" | Let the server reach your pod, `configuration.myconnectsecure.com` and the identity provider (`authprod`, `authprodeu` or `authprodrow` `.myconnectsecure.com`) on port 443 |

## Local (stdio)

Desktop MCP clients start the server as a subprocess:

```json
{
  "mcpServers": {
    "connectsecure": {
      "command": "dotnet",
      "args": ["run", "--project", "/path/to/connectsecure-mcp/ConnectSecureMcp.csproj"]
    }
  }
}
```

Set `CS_URL` and `CS_TENANT` with `dotnet user-secrets` (see [Configuration](#configuration)). The server opens its sign-in page on `http://localhost:3000/login`.

To skip the sign-in page, set `CS_API_KEY` to a ConnectSecure API key. It is used until someone signs in. The key acts as the ConnectSecure user it was created for, so pick a user whose role fits what you'll ask the assistant to do. The format is the one ConnectSecure's API documentation gives: `tenant+client_id:client_secret`.

## Docker (HTTP)

```bash
export CS_URL=https://pod101.myconnectsecure.com CS_TENANT=your-company AUTH_BASE_URL=https://mcp.example.com
export CS_DPKEY_SECRET="$(openssl rand -hex 32)"   # keep it: the key ring can't be read without it
docker compose up -d
```

Put a TLS-terminating reverse proxy in front: users type their ConnectSecure password into this server. In HTTP mode the server refuses to start with open client registration and no redirect allowlist. Set `MCP_DCR_ALLOWED_REDIRECT_URIS` to your MCP clients' callbacks (for Claude: `https://claude.ai/api/mcp/auth_callback`; for Claude Code: `http://localhost/callback`, which matches any port), or require `MCP_DCR_INITIAL_ACCESS_TOKEN` on `/register`.

## Kubernetes (Helm)

```bash
helm upgrade --install connectsecure-mcp helm/connectsecure-mcp \
  --set connectsecure.url=https://pod101.myconnectsecure.com \
  --set connectsecure.tenant=your-company \
  --set ingress.hosts[0].host=mcp.example.com
```

See `helm/connectsecure-mcp/values.yaml`. With more than one replica, use the Redis token store (`CS_TOKEN_STORE_BACKEND=redis`), so that sign-ins, OAuth flow state and the event inbox are shared.

## Connecting MCP clients

Add `https://mcp.example.com/mcp` as a remote MCP server (in Claude: Settings > Connectors > Add custom connector). The client discovers OAuth from `/.well-known/oauth-protected-resource` and sends the user through the ConnectSecure sign-in. When a sign-in lapses, tools return `authenticated=false`: reconnect the connector.

## Alert webhook

`POST /webhooks/connectsecure` takes alerts, fills the event inbox (`cs_events_list`), fires [triggers](triggers.example.json), and evicts the cached reads they affect.

**ConnectSecure's API has no outbound webhook**, so something has to relay its alerts. Any automation that can see them and send an HTTP request works: an n8n or Power Automate flow that reads ConnectSecure's alert emails or polls its API, or your PSA's automation on the tickets ConnectSecure creates.

1. Set `CS_WEBHOOK_SECRET` on this server, at least 32 characters (for example `openssl rand -hex 24`).
2. Have the relay send:

   ```
   POST https://mcp.example.com/webhooks/connectsecure
   Authorization: Bearer <CS_WEBHOOK_SECRET>
   Content-Type: application/json
   ```

   ```json
   {
     "delivery_id": "a-unique-id-for-this-alert",
     "event": "alert.failure",
     "alert_id": 4821,
     "asset_id": 5012,
     "severity": "critical",
     "alert_type": "vulnerability"
   }
   ```

   Use `"event": "alert.resolved"` when an alert clears. `asset_id` is the asset's id in ConnectSecure (`cs_list_assets`); without it, MCP clients can't be pointed at the asset. `severity` and `alert_type` are free text that your trigger and worker rules match on. A repeated `delivery_id` is ignored. Send a JSON array to deliver up to 50 alerts at once.

The inbox keeps ids, severity and alert type only, never a message. Basic authentication (`CS_WEBHOOK_USERNAME`, default `connectsecure-mcp`, with the secret as the password) works too.

## Headless callers (client_credentials)

External skill runners can get an MCP token without a browser:

```env
MCP_CLIENT_CREDENTIALS_ENABLED=true
MCP_SERVICE_CLIENT_ID=skill-runner
MCP_SERVICE_CLIENT_SECRET_FILE=/run/secrets/mcp/service_client_secret
CS_SERVICE_API_KEY_FILE=/run/secrets/cs/service_api_key
```

Calls made with those tokens act as the ConnectSecure user the API key was created for. The server exchanges the key for a short-lived token at ConnectSecure's documented `/w/authorize` endpoint. [INTEROP-SPEC.md](INTEROP-SPEC.md) covers the token request, trigger deliveries and signature verification for runner authors.

## Alert worker

The optional alert worker investigates alerts that match rules you write, and can propose a fix for a technician to approve. It never changes anything itself: it reads through this server's own MCP tools as a ConnectSecure user you choose, and its only way to act is a proposal ([MCP-SURFACE.md#proposals](MCP-SURFACE.md#proposals)).

It needs HTTP mode, the alert webhook, the `proposals` toolset (`MCP_TOOLSETS=default,proposals`), a rules file, a model, and a ConnectSecure API key:

```env
CS_ALERT_WORKER_RULES_FILE=/app/config/alert-worker.json
CS_ALERT_WORKER_PROVIDER=openai        # any OpenAI-compatible API, or anthropic
CS_ALERT_WORKER_MODEL=<model name>
CS_ALERT_WORKER_API_KEY_FILE=/run/secrets/alert-worker/model_key
CS_ALERT_WORKER_CS_API_KEY_FILE=/run/secrets/alert-worker/cs_key
```

- **Provider:** `openai` speaks the chat completions API with tools, which OpenAI, Azure OpenAI, Ollama, vLLM, LiteLLM, OpenRouter and Gemini's OpenAI-compatible endpoint all accept; set `CS_ALERT_WORKER_BASE_URL` for anything but OpenAI (for example `http://ollama:11434/v1`, or an Azure deployment URL with `?api-version=…` and `CS_ALERT_WORKER_API_KEY_HEADER=api-key`). `anthropic` speaks the Messages API. No key is sent when `CS_ALERT_WORKER_API_KEY` is unset, for local models.
- **Identity:** every read and proposal runs as the ConnectSecure user that owns `CS_ALERT_WORKER_CS_API_KEY`. Give it a role that can read what the rules need and nothing more. Its sessions can propose but never approve.
- **Rules:** only alerts that match a rule are investigated. Each rule names its events, conditions (as in triggers: `severities`, `alert_types`, `asset_ids` and their `exclude_` forms), instructions for the model, the read-only tools it may use (`read_tools`, a safe default set when omitted), the writes it may propose (`propose_tools`, none when omitted), whether to complete the inbox event with a summary (`complete_event`), and optional `model`, `max_tokens` and `timeout_seconds`. See [alert-worker.example.json](alert-worker.example.json). The server refuses to start when the file has an unknown field, a write in `read_tools`, or no enabled rule.
- **Limits:** each alert runs at most once per rule. Runs are capped per UTC day (`CS_ALERT_WORKER_MAX_RUNS_PER_DAY`, default 50, shared across replicas with Redis), per run in tokens (`CS_ALERT_WORKER_MAX_TOKENS`, default 60000) and time (`CS_ALERT_WORKER_TIMEOUT_SECONDS`, default 180), and at 12 model calls. Everything ConnectSecure returns is passed to the model marked as untrusted data.
- **Where results go:** a proposal (its reason starts with `[alert worker, rule <name>]`), the summary on the inbox event when `complete_event` is true, and a log line per run with the outcome and token count.

## Configuration

The server reads each setting from an environment variable, and otherwise from the project's [user secrets](https://learn.microsoft.com/aspnet/core/security/app-secrets), which live in your user profile outside the checkout. An environment variable wins over a user secret of the same name.

- **From source (stdio or `dotnet run -- --http`):** use user secrets.

  ```bash
  dotnet user-secrets set CS_URL https://pod101.myconnectsecure.com
  dotnet user-secrets set CS_TENANT your-company
  dotnet user-secrets list
  ```

  `scripts/local-mcp.sh` and `scripts/local-channel.sh` pass the same user secrets to their containers, so they need no local .NET SDK beyond the one-time `dotnet user-secrets set` (or edit `secrets.json` by hand: `~/.microsoft/usersecrets/<id>/secrets.json`, `%APPDATA%\Microsoft\UserSecrets\<id>\secrets.json` on Windows, with `<id>` the `UserSecretsId` in `ConnectSecureMcp.csproj`). They need `jq` to read it.
- **Docker and Kubernetes:** use environment variables, and give secrets as files with the `_FILE` variants (Docker or Kubernetes secrets, a CSI driver).

## Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| `CS_URL` | (required) | Your pod's API URL, for example `https://pod101.myconnectsecure.com` |
| `CS_TENANT` | (required) | The company name you type on the ConnectSecure portal's sign-in page |
| `CS_AUTH_URL` | from the pod's region | ConnectSecure's identity provider, if the default is wrong for your pod |
| `CS_PORTAL_URL`, `CS_CONFIG_URL` | ConnectSecure's own | The portal origin and the tenant lookup service, if ConnectSecure moves them |
| `CS_API_KEY` (`_FILE`) | | Stdio only: API key (`tenant+client_id:client_secret`) used until someone signs in |
| `AUTH_BASE_URL` | `http://localhost:<HTTP_PORT>` | This server's external URL |
| `CS_PUBLIC_URL` | `AUTH_BASE_URL` | Base for login links |
| `HTTP_PORT` | `3000` | Listening port |
| `CS_TOKEN_STORE_BACKEND` | `file` | `file` or `redis` |
| `CS_TOKEN_STORE` | `./data/tokens.json` | File store path |
| `CS_REDIS_CONNECTION` | | Redis connection string |
| `CS_DPKEY_DIR` | `./data/dp-keys` | DataProtection key directory |
| `CS_DPKEY_SECRET` (`_FILE`) | | Encrypts the key ring (AES-256-GCM); at least 32 characters. HTTP mode refuses to start without this or `CS_DPKEY_CERT_FILE`; Windows desktop uses DPAPI when neither is set. Keep it outside the data volume. `CS_DPKEY_UNENCRYPTED=1` skips the check (testing only) |
| `MCP_TOOLSETS` | `default` | Toolsets to expose; see [MCP-SURFACE.md](MCP-SURFACE.md) |
| `MCP_ENABLED_TOOLS` | | Further restrict to these tools |
| `CS_READ_ONLY` | `false` | Refuse every write |
| `CS_API_MAX_TIER`, `CS_API_ALLOW_ADMIN`, `CS_API_ALLOW_DELETE`, `CS_API_ALLOW`, `CS_API_DENY` | | Raw API write policy |
| `CS_API_ALLOW_SENSITIVE_READS` | `false` | Lets the raw API read stored credentials, integration credentials, the agent uninstall secret and attack-surface results (which list leaked passwords) |
| `CS_REQUIRE_HUMAN_CONFIRMATION` | `false` | Refuses confirm-tier writes and actions when the MCP client can't ask the user. Clients that can ask always do, whatever `confirm` the model sends |
| `CS_SPEC_FILE` | (bundled) | A newer ConnectSecure OpenAPI spec; see `tools/spec` |
| `CS_CACHE`, `CS_CACHE_TIERS` | `memory`, `reference,list` | Read cache (see the README's Caching section) |
| `CS_CACHE_MAX_ENTRY_BYTES`, `CS_CACHE_MEMORY_LIMIT_MB` | `4194304`, `256` | Largest cacheable response, and the in-memory cache's total size. A larger read is fetched every time and logged as a warning |
| `CS_WEBHOOK_SECRET` | | Turns on `/webhooks/connectsecure`; at least 32 characters |
| `MCP_ALLOW_HTTP_URLS` | | HTTP mode refuses `http://` for `CS_URL`, `AUTH_BASE_URL`, `CS_PUBLIC_URL` and the ConnectSecure URLs unless they're localhost; `1` skips that (local testing only) |
| `CS_TRIGGERS_FILE` | | Outbound trigger routes |
| `CS_ALERT_WORKER_RULES_FILE` | | Turns on the alert worker; see [Alert worker](#alert-worker) |
| `CS_ALERT_WORKER_PROVIDER`, `CS_ALERT_WORKER_MODEL`, `CS_ALERT_WORKER_BASE_URL` | , , provider's own | `openai` (any OpenAI-compatible API) or `anthropic`; the model; the API base URL |
| `CS_ALERT_WORKER_API_KEY` (`_FILE`), `CS_ALERT_WORKER_API_KEY_HEADER` | | The model provider's key, and the header to send it in when not the provider's default |
| `CS_ALERT_WORKER_CS_API_KEY` (`_FILE`) | | The ConnectSecure API key the worker reads and proposes as |
| `CS_ALERT_WORKER_MAX_RUNS_PER_DAY`, `CS_ALERT_WORKER_MAX_TOKENS`, `CS_ALERT_WORKER_TIMEOUT_SECONDS` | `50`, `60000`, `180` | Daily run cap, and per-run token and time limits |
| `CS_ALERT_WORKER_MCP_URL` | `http://127.0.0.1:<HTTP_PORT>/mcp` | Where the worker reaches this server's MCP endpoint |
| `CS_PROPOSAL_TTL_HOURS`, `CS_PROPOSAL_MAX_PENDING` | `24`, `200` | How long a proposal waits for approval (1-168 hours), and how many can be pending at once; see [MCP-SURFACE.md#proposals](MCP-SURFACE.md#proposals) |
| `MCP_DCR_ALLOWED_REDIRECT_URIS`, `MCP_DCR_INITIAL_ACCESS_TOKEN` | | Client registration guards (HTTP mode needs one) |
| `MCP_CORS_ALLOWED_ORIGINS` | | Browser origins allowed to call the server |
| `TRUSTED_PROXY_CIDRS` | loopback | Reverse proxies whose `X-Forwarded-For`/`-Proto` are trusted. Set it to your proxy's address range, or every client shares the proxy's rate limits; anything in the range can claim any client IP |
| `MCP_METRICS_ENABLED`, `MCP_METRICS_TOKEN` | | Prometheus `/metrics` |
| `CS_TIMEZONE` | UTC | Organisation time zone for date hints |
| `MCP_TOOL_TIMEOUT_SECONDS` | `200` | Longest a tool call may run (1 to 230) |
| `MCP_ACCESS_TOKEN_TTL_SECONDS`, `MCP_SESSION_MAX_AGE_DAYS` | `3600`, `30` | MCP access token lifetime, and the longest a sign-in can last; ConnectSecure's own limit may be about 12 hours (see [How sign-in works](#how-sign-in-works)) |
| `LOG_FORMAT` | `text` | `text` or `json` |

Every secret also accepts a `_FILE` variant that names a file holding the value.
