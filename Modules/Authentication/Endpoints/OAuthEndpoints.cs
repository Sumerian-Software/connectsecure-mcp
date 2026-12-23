#pragma warning disable IDE0005 // Using directives flagged as unnecessary but are required for the code
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Web;

namespace ConnectSecureMcp.Modules.Authentication.Endpoints;

/// <summary>
/// OAuth 2.1 PKCE authentication endpoints as minimal API
/// </summary>
internal static class OAuthEndpoints {
    public static void MapOAuthEndpoints(this IEndpointRouteBuilder app, bool desktop) {
        // OAuth 2.1 discovery endpoints
        app.MapProtectedResourceMetadata();
        app.MapAuthorizationServerMetadata();
        app.MapMcpSchema();

        // OAuth 2.1 PKCE flow
        app.MapDynamicClientRegistration();
        app.MapAuthorize();
        app.MapSignIn();
        app.MapServerPages();
        app.MapTokenExchange();

        // Direct browser login (bypasses MCP client PKCE)
        if (desktop) {
            app.MapDirectLogin();
        } else {
            app.MapGet("/login", (AppConfig config) => ServerPages.Message(config, "Sign in again",
                "Disconnect and reconnect the ConnectSecure connector in your MCP client."));
        }
    }
}
