using Serilog;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Common.Security;
using ConnectSecureMcp.Modules.Mcp;

namespace ConnectSecureMcp.Modules.Hosting;

/// <summary>Desktop host: MCP over stdio, with a local OAuth listener for sign-in.</summary>
internal static class StdioHost {
    public static async Task<int> RunAsync(string[] args, AppConfig appConfig, DateTime startedAt, string logFormat) {
        Directory.CreateDirectory("logs");
        UnixFilePermissions.TrySetDirectoryUserOnly("logs");

        var builder = WebApplication.CreateBuilder(args);
        builder.Configuration.AddUserSecretsAndEnvironment(args);

        builder.UseConnectSecureMcpSerilog(logFormat, McpHostMode.DesktopStdio);
        builder.AddConnectSecureMcpCore(appConfig, McpHostMode.DesktopStdio)
            .WithStdioServerTransport();
        builder.Services.AddHostedService<DesktopLoginBootstrapService>();

        var actualHttpPort = HostingSetup.ProbePort(appConfig.HttpPort);
        if (actualHttpPort != appConfig.HttpPort) {
            AppConfigRuntime.EffectivePublicBaseUrl = $"http://localhost:{actualHttpPort}";
            AppConfigRuntime.PortFallbackActive = true;
            Log.Warning(
                "Port {Port} is in use; OAuth server bound to {Fallback}. Login URL updated for this session — free port {Port} and restart to use AUTH_BASE_URL again.",
                appConfig.HttpPort, AppConfigRuntime.EffectivePublicBaseUrl, appConfig.HttpPort);
        }

        builder.WebHost.ConfigureKestrel(options => {
            if (HttpStartupGuards.StdioOAuthBindAllInterfaces()) {
                options.ListenAnyIP(actualHttpPort);
            } else {
                options.ListenLocalhost(actualHttpPort);
            }
        });

        var app = builder.Build();
        app.UseMiddleware<SecurityHeadersMiddleware>();
        if (!HttpStartupGuards.StdioOAuthBindAllInterfaces()) {
            // A web page using DNS rebinding reaches this listener under its own host name; only loopback names are ours.
            app.Use((context, next) => context.Request.Host.Host is "localhost" or "127.0.0.1" or "[::1]" or "::1"
                ? next(context)
                : Results.StatusCode(StatusCodes.Status421MisdirectedRequest).ExecuteAsync(context));
        }
        app.MapConnectSecureMcpCommon(startedAt, McpHostMode.DesktopStdio);

        var loginUrl = ConnectSecureMcpConstants.GetLoginUrl(appConfig);
        Log.Information("ConnectSecure MCP ready (desktop stdio)");
        if (appConfig.ConnectSecure.UsesApiKey) {
            Log.Information("Using CS_API_KEY until someone signs in at {LoginUrl}", loginUrl);
        } else {
            Log.Information("Sign in: {LoginUrl}", loginUrl);
        }
        Log.Information("Status page: {BaseUrl}/", AppConfigRuntime.ResolvePublicBaseUrl(appConfig));

        await app.RunAsync().ConfigureAwait(false);
        return 0;
    }
}
