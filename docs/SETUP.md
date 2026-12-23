# Setup & Deployment Guide

- [How sign-in works](#how-sign-in-works)
- [Troubleshooting sign-in](#troubleshooting-sign-in)
- [Local (stdio)](#local-stdio)
- [Docker (HTTP)](#docker-http)
- [Kubernetes (Helm)](#kubernetes-helm)
- [Connecting MCP clients](#connecting-mcp-clients)
- [Alert webhook](#alert-webhook)
- [Headless callers (client_credentials)](#headless-callers-client_credentials)
- [Configuration](#configuration)
- [Configuration reference](#configuration-reference)

## How sign-in works

Every MCP call runs as a real ConnectSecure user, with that user's role. No shared API key sits behind the MCP tools.

1. The MCP client (Claude, VS Code, ChatGPT, …) runs OAuth 2.1 with PKCE against this server (`/authorize`, `/token`, dynamic client registration on `/register`).
2. `/authorize` sends the browser to this server's sign-in page, which offers three ways in: the user's ConnectSecure **email, password and two-factor code**, **Sign in at ConnectSecure** for SSO, passkeys and security keys ([below](#sso-passkeys-and-security-keys)), or **Use an API key** ([below](#api-keys)). If ConnectSecure lists an SSO provider for the tenant, the page leaves out the password form; accounts with a password can still use it at ConnectSecure. The server checks this hourly, and offers all three when it can't tell.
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

### API keys

An API key is the sign-in ConnectSecure documents for its API. Choose **Use an API key** on the sign-in page and enter the key's client ID and secret. The server adds the company name from `CS_TENANT`, so a key for another tenant is refused.

- **It acts as one user.** Everything done with a key counts as the ConnectSecure user it was created for, with that user's role. Give each person their own key.
- **It lasts longer.** The server exchanges the key for short-lived tokens as needed, so the session lasts until `MCP_SESSION_MAX_AGE_DAYS` (default 30), not about 12 hours.
- **The key is stored.** Unlike a password, the server keeps it, encrypted at rest, until the user signs out or the session ends. Signing out doesn't revoke the key: do that in ConnectSecure.

Desktop mode can use `CS_API_KEY` instead ([Local (stdio)](#local-stdio)), and callers without a browser use [client_credentials](#headless-callers-client_credentials).

### What to know before you deploy it

- **Passwords pass through this server**, unless the user chooses **Sign in at ConnectSecure**. ConnectSecure only lets its own portal receive a sign-in, so this server can't hand users to ConnectSecure's login page and get them back. Run it only where you'd trust it with those credentials, over HTTPS.
- **One tenant per server.** `CS_TENANT` fixes the company. The sign-in page doesn't ask for it, and an account without a role in that tenant is refused.
- **SSO, passkeys and security keys** work only through **Sign in at ConnectSecure**. An account still being set up (a new password, two-factor not finished) has to sign in to the portal once first.
- **It follows ConnectSecure's login pages.** They aren't a published interface. If ConnectSecure changes them, password sign-in stops with "ConnectSecure showed a sign-in page this server doesn't recognise" until this server is updated.
- **Lockout.** Five failed sign-ins for one email or API key within 15 minutes block it on this server, and ConnectSecure's own throttling applies too.

## Troubleshooting sign-in

| Message | Fix |
|---|---|
| "ConnectSecure doesn't know this server's tenant" | Set `CS_TENANT` to the company name exactly as you type it on the portal's sign-in page |
| "This tenant is on pod…, but CS_URL points at …" | Set `CS_URL` to the pod the message names, for example `https://pod101.myconnectsecure.com` |
| "This account has no role in the ConnectSecure tenant" | The user belongs to another tenant, or needs a role in this one |
| "This account signs in through an external identity provider (SSO)" | Choose **Sign in at ConnectSecure** on the sign-in page |
| "That address has no sign-in code" | The portal wasn't signed in yet, so it dropped the code. Sign in to the portal, then choose **Get code** again |
| "ConnectSecure wants this account to finish its setup" | Sign in to the ConnectSecure portal once, then try again |
| "ConnectSecure rejected the client ID or secret" | Check both values, that the key still exists, and that `CS_TENANT` is the company the key belongs to |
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

See `helm/connectsecure-mcp/values.yaml`. With more than one replica, use the Redis token store (`CS_TOKEN_STORE_BACKEND=redis`), so that sign-ins and OAuth flow state are shared.

## Connecting MCP clients

Add `https://mcp.example.com/mcp` as a remote MCP server (in Claude: Settings > Connectors > Add custom connector). The client discovers OAuth from `/.well-known/oauth-protected-resource` and sends the user through the ConnectSecure sign-in. When a sign-in lapses, tools return `authenticated=false`: reconnect the connector.

## Alert webhook

`POST /webhooks/connectsecure` takes alerts and evicts the cached reads they affect, so the next read is fresh. MCP clients subscribed to an asset are told when an alert names it. The server doesn't store the alerts.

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
     "event": "alert.failure",
     "alert_id": 4821,
     "asset_id": 5012
   }
   ```

   Use `"event": "alert.resolved"` when an alert clears. `asset_id` is the asset's id in ConnectSecure (`cs_list_assets`); without it, cached reads are evicted for the whole tenant. Other fields are ignored. Send a JSON array to deliver up to 50 alerts at once.

Basic authentication (`CS_WEBHOOK_USERNAME`, default `connectsecure-mcp`, with the secret as the password) works too.

## Headless callers (client_credentials)

Scheduled jobs and other callers without a browser can get an MCP token with the OAuth 2.1 `client_credentials` grant:

```env
MCP_CLIENT_CREDENTIALS_ENABLED=true
MCP_SERVICE_CLIENT_ID=skill-runner
MCP_SERVICE_CLIENT_SECRET_FILE=/run/secrets/mcp/service_client_secret
CS_SERVICE_API_KEY_FILE=/run/secrets/cs/service_api_key
```

Calls made with those tokens act as the ConnectSecure user the API key was created for. The server exchanges the key for a short-lived token at ConnectSecure's documented `/w/authorize` endpoint. Give that user a role with only what the caller needs.

Request a token with HTTP Basic or form fields, not both:

```bash
curl -s https://mcp.example.com/token \
  -u "skill-runner:$MCP_SERVICE_CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d resource=https://mcp.example.com/mcp
```

Send the `access_token` as `Authorization: Bearer mcp_…`. There's no refresh token: request a new one when it expires (`MCP_ACCESS_TOKEN_TTL_SECONDS`).

## Configuration

The server reads each setting from an environment variable, and otherwise from the project's [user secrets](https://learn.microsoft.com/aspnet/core/security/app-secrets), which live in your user profile outside the checkout. An environment variable wins over a user secret of the same name.

- **From source (stdio or `dotnet run -- --http`):** use user secrets.

  ```bash
  dotnet user-secrets set CS_URL https://pod101.myconnectsecure.com
  dotnet user-secrets set CS_TENANT your-company
  dotnet user-secrets list
  ```

  `scripts/local-mcp.sh` passes the same user secrets to its container, so it needs no local .NET SDK beyond the one-time `dotnet user-secrets set` (or edit `secrets.json` by hand: `~/.microsoft/usersecrets/<id>/secrets.json`, `%APPDATA%\Microsoft\UserSecrets\<id>\secrets.json` on Windows, with `<id>` the `UserSecretsId` in `ConnectSecureMcp.csproj`). It needs `jq` to read it.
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
| `MCP_DCR_ALLOWED_REDIRECT_URIS`, `MCP_DCR_INITIAL_ACCESS_TOKEN` | | Client registration guards (HTTP mode needs one) |
| `MCP_CORS_ALLOWED_ORIGINS` | | Browser origins allowed to call the server |
| `TRUSTED_PROXY_CIDRS` | loopback | Reverse proxies whose `X-Forwarded-For`/`-Proto` are trusted. Set it to your proxy's address range, or every client shares the proxy's rate limits; anything in the range can claim any client IP |
| `MCP_METRICS_ENABLED`, `MCP_METRICS_TOKEN` | | Prometheus `/metrics` |
| `CS_TIMEZONE` | UTC | Organisation time zone for date hints |
| `MCP_TOOL_TIMEOUT_SECONDS` | `200` | Longest a tool call may run (1 to 230) |
| `MCP_ACCESS_TOKEN_TTL_SECONDS`, `MCP_SESSION_MAX_AGE_DAYS` | `3600`, `30` | MCP access token lifetime, and the longest a sign-in can last; ConnectSecure's own limit may be about 12 hours (see [How sign-in works](#how-sign-in-works)) |
| `LOG_FORMAT` | `text` | `text` or `json` |

Every secret also accepts a `_FILE` variant that names a file holding the value.
