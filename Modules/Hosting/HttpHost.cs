using Serilog;
using ConnectSecureMcp.Modules.Authentication.Middleware;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Middleware;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Common.Security;
using ConnectSecureMcp.Modules.Mcp;
using ConnectSecureMcp.Modules.ConnectSecure.Endpoints;

namespace ConnectSecureMcp.Modules.Hosting;

/// <summary>Streamable HTTP host for multi-user deployments (Docker, Kubernetes).</summary>
internal static class HttpHost {
    public static async Task<int> RunAsync(string[] args, AppConfig appConfig, DateTime startedAt, string logFormat) {
        var app = Build(args, appConfig, startedAt, logFormat);

        Log.Information("ConnectSecure MCP server running on http://localhost:{Port}", appConfig.HttpPort);
        Log.Information("MCP HTTP transport | sessionMode={SessionMode}", McpHttpTransportConfiguration.ResolveSessionMode());
        Log.Information("MCP endpoint: http://localhost:{Port}/mcp", appConfig.HttpPort);
        Log.Information("ConnectSecure identity provider: {AuthUrl}", appConfig.ConnectSecure.AuthUrl);
        if (appConfig.ConnectSecure.UsesApiKey) {
            Log.Warning("CS_API_KEY is ignored in HTTP mode: every MCP user signs in as themselves. " +
                "Use MCP_CLIENT_CREDENTIALS_ENABLED with CS_SERVICE_API_KEY for headless callers.");
        }

        await app.RunAsync().ConfigureAwait(false);
        return 0;
    }

    internal static WebApplication Build(
        string[] args, AppConfig appConfig, DateTime startedAt, string logFormat,
        Action<WebApplicationBuilder>? configure = null) {
        HttpStartupGuards.EnsureHttpModeSecurity();
        DataProtectionKeyRing.EnsureProtectedForServer();
        HttpStartupGuards.EnsureUrlsUseTls(
            ("CS_URL", appConfig.ConnectSecure.Url),
            ("AUTH_BASE_URL", appConfig.AuthBaseUrl),
            ("PUBLIC_BASE_URL", appConfig.PublicBaseUrl),
            ("CS_AUTH_URL", appConfig.ConnectSecure.AuthUrl),
            ("CS_PORTAL_URL", appConfig.ConnectSecure.PortalUrl),
            ("CS_CONFIG_URL", appConfig.ConnectSecure.ConfigUrl));

        var builder = WebApplication.CreateBuilder(args);
        builder.Configuration.AddUserSecretsAndEnvironment(args);

        // HTTP/AKS mode: never silently fall back to "default" session for handlers
        // that lack an HttpContext. Each request must carry its own bearer.
        TokenStoreRuntime.DisableDefaultFallback = true;

        builder.UseConnectSecureMcpSerilog(logFormat, McpHostMode.Http);
        builder.AddConnectSecureMcpCore(appConfig, McpHostMode.Http)
            .WithHttpTransport(McpHttpTransportConfiguration.Configure);

        // Trust X-Forwarded-* only from TRUSTED_PROXY_CIDRS (private ranges by default).
        TrustedProxyConfiguration.Configure(builder.Services);
        builder.Services.AddHsts(o => {
            o.Preload = true;
            o.IncludeSubDomains = true;
            o.MaxAge = TimeSpan.FromDays(180);
        });
        builder.Services.AddMcpCors();
        builder.WebHost.ConfigureKestrel(options => {
            options.ListenAnyIP(appConfig.HttpPort);
        });
        configure?.Invoke(builder);

        var app = builder.Build();

        app.UseForwardedHeaders();
        app.UseHsts();
        app.UseMiddleware<SecurityHeadersMiddleware>();
        app.UseCors(McpCorsConfiguration.PolicyName);
        app.MapConnectSecureMcpCommon(startedAt, McpHostMode.Http);
        app.MapConnectSecureWebhook();

        app.UseWhen(
            ctx => ctx.Request.Path.StartsWithSegments("/mcp"),
            branch => {
                branch.UseMiddleware<RequestLoggingMiddleware>();
                branch.UseMiddleware<McpAuthenticationMiddleware>();
            });

        app.MapMcp("/mcp").DisableAntiforgery();
        return app;
    }
}
