# Contributing to ConnectSecure MCP Server

Thanks for your interest in contributing. This project bridges [ConnectSecure](https://connectsecure.com/) to the [Model Context Protocol](https://modelcontextprotocol.io/) so MCP clients can query and manage vulnerability data safely, as the signed-in ConnectSecure user.

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before participating.

## Getting started

### Prerequisites

- The [.NET 11 SDK](https://dotnet.microsoft.com/download), or Docker (every command below has a Docker form)
- To try changes against ConnectSecure: a tenant and a user in it (see [docs/SETUP.md](docs/SETUP.md)). Use a test company and test assets for anything that writes

### Build

```bash
git clone https://github.com/Sumerian-Software/connectsecure-mcp.git
cd connectsecure-mcp
dotnet restore ConnectSecureMcp.csproj --locked-mode
dotnet build ConnectSecureMcp.csproj -c Release --no-restore
```

Without a local .NET 11 SDK, run the same steps in the SDK image (the Dockerfile pins the same version):

```bash
docker run --rm -v "$PWD":/src -w /src mcr.microsoft.com/dotnet/sdk:11.0.100 sh -c '
  dotnet restore ConnectSecureMcp.csproj --locked-mode &&
  dotnet build ConnectSecureMcp.csproj -c Release --no-restore'
```

Add `-v ~/.nuget/packages:/root/.nuget/packages` to reuse your package cache between runs. The project restores in locked mode from `packages.lock.json`.

To build the container image: `docker build -t connectsecure-mcp:local-dev .`

### Running it

Set `CS_URL`, `CS_TENANT` and any other settings with `dotnet user-secrets` (see [docs/SETUP.md#configuration](docs/SETUP.md#configuration)):

```bash
dotnet user-secrets set CS_URL https://pod101.myconnectsecure.com
dotnet user-secrets set CS_TENANT your-company
```

- Stdio mode (desktop MCP client): `dotnet run`
- HTTP mode (production-like): `dotnet run -- --http`. It refuses to start with open client registration unless `MCP_DCR_INITIAL_ACCESS_TOKEN` or `MCP_DCR_ALLOWED_REDIRECT_URIS` is set
- Claude Code channel: `dotnet run -- --channel` with `CS_CHANNEL_SERVER_URL` set, or `scripts/local-channel.sh`

### Testing changes against a real ConnectSecure server

`scripts/local-mcp.sh` builds the working tree in Docker (no local .NET SDK needed) and runs it as a stdio MCP server, with the OAuth listener on `127.0.0.1:${HTTP_PORT:-3000}` and tokens in the `connectsecure-mcp-local-data` volume.

1. Set `CS_URL`, `CS_TENANT` and, if 3000 is taken, `HTTP_PORT` with `dotnet user-secrets`. Optionally set `CS_API_KEY` to skip the sign-in page. The script passes your user secrets to the container (it needs `jq`); variables set in the shell win.
2. Register it with your MCP client. For Claude Code, a project `.mcp.json` (gitignored):
   ```json
   { "mcpServers": { "connectsecure-local": { "type": "stdio", "command": "scripts/local-mcp.sh" } } }
   ```
3. Connect, call `cs_auth_status` and open the `login_url` it returns to sign in with your ConnectSecure email, password and two-factor code. The session survives restarts.
4. After a code change, reconnect the server: it rebuilds first. A cold rebuild can outlast the client's startup timeout (`MCP_TIMEOUT` in Claude Code), so build once with `docker build -t connectsecure-mcp:local-dev .` before reconnecting.

Set `CS_LOG_UPSTREAM_ERRORS=1` (user secret or shell) to see ConnectSecure's reason for rejected requests in the server's stderr log.

## Project layout

| Path | Purpose |
| ---- | ------- |
| `Program.cs` | Picks the host mode (`--http`, `--channel`, otherwise desktop stdio) |
| `Modules/` | One folder per module. Each has an `IModuleRegistrar` (`Modules/IModuleRegistrar.cs`) that registers its services; `Modules/Modules.cs` runs them in `Priority` order |
| `Modules/Authentication/` | OAuth 2.1 authorization server, PKCE, DCR, encrypted token storage (file or Redis) |
| `Modules/ConnectSecure/` | ConnectSecure client and credentials (`Services/`), sign-in at ConnectSecure's identity provider and token renewal (`SignIn/`), the read cache (`Caching/`), the API operation catalog and its overlay (`Catalog/`), raw API tools and the write policy (`RawApi/`), the alert webhook receiver (`Endpoints/`) and the event inbox (`Events/`) |
| `Modules/Mcp/` | MCP tools (`ConnectSecureMcpTools.*.cs`, one file per area), the toolset registry (`McpToolsets.cs`), the tool filter pipeline with audit, read-only, time and size limits (`McpServerSetup.cs`, `McpToolLimits.cs`), session instructions and HTTP transport options |
| `Modules/Triggers/` | Outbound CloudEvents triggers for alert events, cron schedules and on-demand fires |
| `Modules/Channel/` | Claude Code channel (`--channel`) |
| `Modules/Web/` | The server-rendered pages (Razor components in `Pages/`) with their stylesheets and fonts (`Assets/`, embedded in the binary), following the Sumerian Software styleguide. No inline styles or scripts: the Content-Security-Policy blocks them |
| `Modules/Common/` | Shared config, security helpers (`SecretEnv`, startup guards, CORS), middleware, metrics, request-path logging (`HotPathLog`) |
| `Modules/Hosting/` | HTTP and stdio host setup |
| `schema/` | The bundled ConnectSecure OpenAPI spec (`tools/spec/` updates it) |
| `helm/connectsecure-mcp/` | Kubernetes chart |
| `docs/` | Setup guide, MCP surface reference, example trigger routes |
| `scripts/` | `local-mcp.sh`, `local-channel.sh` |

Typed tools get a `ConnectSecureClient` for the caller through `WithClient` and call ConnectSecure directly. A new tool must be added to a toolset in `McpToolsets.cs`, or the server refuses to start, and needs MCP annotations (`ReadOnly`, `Destructive`, `Idempotent`, `OpenWorld`) on its `[McpServerTool]` attribute. Tools that change ConnectSecure are registered as writes so `CS_READ_ONLY` refuses them; tools that act on live systems belong in the opt-in `actions` toolset and go through `RunActionAsync`, which previews first.

## Making changes

1. **Fork** the repository and create a branch from `dev`. Pull requests target `dev`; `main` holds released code.
2. **Keep scope focused**: one logical change per pull request.
3. **Match existing style**: nullable enabled, file-scoped namespaces where used.
4. **Keep comments minimal.** Write one only when the code can't say it: a non-obvious reason, a constraint or workaround that would otherwise be "fixed" back into a bug, or a link to the external documentation a value comes from. Don't restate the code or describe the change; that belongs in the commit message. Keep XML doc comments short where the surrounding code has them.
5. **Zero warnings.** The build runs with `AnalysisMode=All` and `TreatWarningsAsErrors`. Fix warnings rather than suppressing them; if a rule truly doesn't fit, scope the suppression as narrowly as possible and give the reason.
6. **Keep CodeQL clean.** CodeQL runs the `security-and-quality` queries on every PR. Patterns it flags here: `foreach` loops that only filter or map (use LINQ), catch-all `catch (Exception)` outside true boundaries (catch specific exceptions, or filter with `when`), empty catch blocks, overly complex boolean expressions, float equality, `Path.Combine` (use `Path.Join`), and undisposed locals.
7. **Update the docs.** README.md for new tools, env vars or deployment changes (the tool tables list each tool's annotations, and every setting the code reads belongs in the configuration reference in docs/SETUP.md); and a line under `## [Unreleased]` in `CHANGELOG.md` for anything a user or operator would notice.
8. **Keep tenant details out.** The repository is public: no company names, tenant URLs, company, asset or ticket ids from a real instance in code, docs, commit messages or PR text. Use placeholders such as `https://pod101.myconnectsecure.com` and `https://mcp.example.com`.
9. **Run the build** (above) before opening a PR, and try the change against a running server.

## Pull requests

- Describe the problem and your approach; say in the PR template how you checked it.
- Note any ConnectSecure API quirks you discovered.
- Do not commit secrets (tokens, client secrets). Keep local settings in `dotnet user-secrets`.
- Pull requests are merged by rebase, without merge commits, so each commit lands on `dev` as written: keep commits self-contained with clear messages.

CI runs the build, a vulnerable NuGet package scan, a container smoke test and image scan, and CodeQL.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting. Do not open public issues for security bugs.

## Questions

Open a [GitHub Discussion](https://github.com/Sumerian-Software/connectsecure-mcp/discussions) or issue for questions that are not security-sensitive.

## Releases

1. On `dev`, move the `## [Unreleased]` entries in `CHANGELOG.md` under a new `## [x.y.z] - YYYY-MM-DD` heading, and set `version` and `appVersion` in `helm/connectsecure-mcp/Chart.yaml` to `x.y.z`. CI fails if these three disagree.
2. Open a pull request from `dev` into `main`. After it merges, tag `main`: `git tag -a vx.y.z -m "..." && git push origin vx.y.z`.
3. Approve the `release` environment deployment. The workflow checks the tag against the CHANGELOG and chart, publishes the signed image, and creates the GitHub release from the CHANGELOG section.
