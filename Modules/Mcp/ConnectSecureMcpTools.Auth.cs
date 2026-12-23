using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Authentication.Models;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Services;
using ConnectSecureMcp.Modules.ConnectSecure.SignIn;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    internal static readonly (string Capability, string Endpoint)[] PermissionProbes = [
        ("companies", "/r/company/companies"),
        ("assets", "/r/asset/asset_view"),
        ("vulnerabilities", "/r/report_queries/problems_summary"),
        ("jobs", "/r/company/jobs_view"),
        ("report_jobs", "/r/company/report_jobs_view"),
        ("active_directory", "/report_queries/ad_users_view"),
        ("integrations", "/r/integration/integration_rules"),
        ("schedules", "/r/company/scheduler"),
        ("users", "/r/user/get_users")
    ];

    private static readonly Dictionary<string, string> FirstRow = new(StringComparer.Ordinal) { ["skip"] = "0", ["limit"] = "1" };

    private static string ExplainStatus(int status) => status switch {
        >= 200 and < 300 => "ok",
        401 => "refused (the user's ConnectSecure role may not allow it)",
        403 => "forbidden (the user's ConnectSecure role doesn't allow it)",
        404 => "not found (feature not available on this server)",
        408 => "timeout",
        0 => "network error",
        _ => $"http {status}"
    };

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description(ConnectSecureMcpConstants.CsAuthStatusDescription)]
    public static async Task<string> CsAuthStatus(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        ITokenStore tokenStore,
        AppConfig appConfig,
        CancellationToken cancellationToken = default) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client == null) {
            return ConnectSecureMcpConstants.AuthErrorMessage(appConfig);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(10));

        try {
            await client.GetAsync<JsonElement>("/r/company/companies", FirstRow, cts.Token).ConfigureAwait(false);
            var session = await CurrentSessionAsync(httpContextAccessor, tokenStore, cancellationToken).ConfigureAwait(false);
            return JsonSerializer.Serialize(new {
                authenticated = true,
                signed_in_as = session?.Principal ?? (client.UsesApiKey ? "API key (CS_API_KEY)" : null),
                method = client.UsesApiKey ? "api_key" : "session",
                tenant = appConfig.ConnectSecure.Tenant,
                cs_url = appConfig.ConnectSecure.Url,
                message = ConnectSecureMcpConstants.AuthenticatedMessage,
                login_url = ConnectSecureMcpConstants.GetLoginUrl(appConfig)
            }, ToolJsonOptions);
        } catch (UnauthorizedAccessException) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        } catch (TaskCanceledException) {
            return JsonSerializer.Serialize(new {
                authenticated = false,
                error = ConnectSecureMcpConstants.AuthTimeoutError,
                login_url = ConnectSecureMcpConstants.GetLoginUrl(appConfig)
            }, ToolJsonOptions);
        } catch (HttpRequestException ex) {
            return JsonSerializer.Serialize(new {
                authenticated = false,
                error = string.Format(CultureInfo.InvariantCulture, ConnectSecureMcpConstants.AuthNetworkErrorFormat, ex.Message),
                login_url = ConnectSecureMcpConstants.GetLoginUrl(appConfig)
            }, ToolJsonOptions);
        }
    }

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Show who this MCP session acts as in ConnectSecure (email, tenant and roles), when its token expires, " +
                 "and, with probe_permissions=true, which areas the user's ConnectSecure role can read.")]
    public static async Task<string> CsWhoami(
        AppConfig appConfig,
        IHttpContextAccessor? httpContextAccessor,
        ITokenStore tokenStore,
        ConnectSecureClientFactory clientFactory,
        [Description("Also probe ConnectSecure endpoints to see which areas the user's role can read")] bool probe_permissions = false,
        IProgress<ProgressNotificationValue>? progress = null,
        CancellationToken cancellationToken = default) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client is null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        var session = await CurrentSessionAsync(httpContextAccessor, tokenStore, cancellationToken).ConfigureAwait(false);
        var identity = new {
            authenticated = true,
            signed_in_as = session?.Principal,
            method = client.UsesApiKey ? "api_key" : "session",
            tenant = appConfig.ConnectSecure.Tenant,
            cs_url = appConfig.ConnectSecure.Url,
            roles = session is null ? [] : ConnectSecureIdentity.Roles(JwtClaimsReader.TryReadClaims(ConnectSecureCredential.Secret(session.AccessToken))),
            token_expires_at = !client.UsesApiKey && session is { ExpiresAt: > 0 } s
                ? DateTimeOffset.FromUnixTimeMilliseconds(s.ExpiresAt).ToString("O", CultureInfo.InvariantCulture)
                : null,
            session_started_at = session is { CreatedAt: > 0 } c
                ? DateTimeOffset.FromUnixTimeMilliseconds(c.CreatedAt).ToString("O", CultureInfo.InvariantCulture)
                : null
        };
        if (!probe_permissions) {
            return JsonSerializer.Serialize(identity, ToolJsonOptions);
        }

        var total = PermissionProbes.Length;
        var done = 0;
        McpInteractions.ReportProgress(progress, 0, total, "Probing ConnectSecure permissions...");
        var results = await Task.WhenAll(PermissionProbes.Select(async p => {
            int status;
            try {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(8));
                status = (await client.SendRawAsync(HttpMethod.Get, p.Endpoint, FirstRow, null, cts.Token).ConfigureAwait(false)).Status;
            } catch (TaskCanceledException) {
                status = 408;
            } catch (HttpRequestException) {
                status = 0;
            }
            McpInteractions.ReportProgress(progress, Interlocked.Increment(ref done), total, $"Probed {p.Capability}");
            return new { capability = p.Capability, endpoint = p.Endpoint, status, allowed = status is >= 200 and < 300, reason = ExplainStatus(status) };
        })).ConfigureAwait(false);

        return JsonSerializer.Serialize(new {
            identity,
            permissions = new {
                allowed = results.Where(r => r.allowed).Select(r => r.capability),
                denied = results.Where(r => r.status is 401 or 403).Select(r => r.capability),
                probes = results
            }
        }, ToolJsonOptions);
    }

    [McpServerTool(ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Sign out: revoke this session's ConnectSecure token and end the MCP session. The MCP client must sign in again afterwards.")]
    public static async Task<string> CsSignOut(
        AppConfig appConfig,
        IHttpContextAccessor? httpContextAccessor,
        ITokenStore tokenStore,
        ConnectSecureSignIn signIn,
        CancellationToken cancellationToken = default) {
        var session = await CurrentSessionAsync(httpContextAccessor, tokenStore, cancellationToken).ConfigureAwait(false);
        if (session is null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        await signIn.RevokeAsync(session.RefreshToken, cancellationToken).ConfigureAwait(false);
        var removed = await tokenStore.InvalidateSessionAsync(session.SessionId).ConfigureAwait(false);
        return JsonSerializer.Serialize(new {
            success = removed,
            message = "Signed out of ConnectSecure. Reconnect the connector (or open the login URL) to sign in again.",
            login_url = ConnectSecureMcpConstants.GetLoginUrl(appConfig)
        }, ToolJsonOptions);
    }

    [McpServerTool(Name = ConnectSecureCacheObservation.ClearCacheToolName, ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Clear this session's cached ConnectSecure reads so the next calls fetch fresh data. Use when a result says it was served from cache and you need current values.")]
    public static async Task<string> CsClearCache(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        CancellationToken cancellationToken = default) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client == null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        var cleared = await client.ClearSessionCacheAsync(cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Serialize(new {
            success = cleared,
            message = cleared
                ? "Cached reads for this session were cleared. Repeat the request to fetch fresh data."
                : "The cache could not be cleared. Results marked as cached expire on their own within their TTL."
        }, ToolJsonOptions);
    }

    private static async Task<UserTokenEntry?> CurrentSessionAsync(
        IHttpContextAccessor? httpContextAccessor, ITokenStore tokenStore, CancellationToken cancellationToken) {
        var ctx = httpContextAccessor?.HttpContext;
        if (ctx != null) {
            var authHeader = ctx.Request.Headers.Authorization.ToString();
            return authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                ? await tokenStore.GetTokenAsync(authHeader[7..], cancellationToken).ConfigureAwait(false)
                : null;
        }
        return await tokenStore.GetDefaultTokenAsync(cancellationToken).ConfigureAwait(false);
    }
}
