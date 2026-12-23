using ConnectSecureMcp.Modules.Authentication.Models;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Web;

namespace ConnectSecureMcp.Modules.Authentication.Endpoints;

/// <summary>
/// Direct browser login for desktop stdio mode (no MCP client PKCE).
/// </summary>
internal static class DirectLoginEndpoint {
    public static void MapDirectLogin(this IEndpointRouteBuilder app) {
        app.MapGet("/login", DirectLogin)
            .RequireRateLimiting("oauth");
        app.MapGet("/success", (AppConfig config) => ServerPages.Message(config, "Signed in",
            "You can close this tab. Return to your MCP client and retry your request; no restart is needed.", tone: "success"));
        app.MapDesktopStatus();
    }

    private static IResult DirectLogin(AppConfig config, IOAuthFlowStore flowStore) {
        flowStore.CleanExpiredEntries();

        var state = SignInEndpoints.NewState();
        flowStore.AddPending(state, new PendingAuth {
            ClientRedirectUri = $"{AppConfigRuntime.ResolveAuthBaseUrl(config)}/success",
            ClientState = null,
            ClientCodeChallenge = string.Empty,
            ClientCode = string.Empty,
            Expires = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + SignInEndpoints.PendingLifetimeMs,
            IsDirectLogin = true
        });

        return Results.Redirect(SignInEndpoints.SignInUrl(config, state));
    }
}
