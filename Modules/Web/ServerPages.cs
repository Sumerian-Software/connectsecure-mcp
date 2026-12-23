using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http.HttpResults;
using ConnectSecureMcp.Modules.Authentication.Endpoints;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Web.Pages;

namespace ConnectSecureMcp.Modules.Web;

/// <summary>The server-rendered pages, and the stylesheets and fonts they load.</summary>
internal static class ServerPages {
    internal const string AssetsPath = "/signin/assets";
    internal const string DonePath = "signin/done";
    internal const string FailedPath = "signin/failed";

    private static readonly Dictionary<string, string> Assets = new(StringComparer.Ordinal) {
        ["tokens.css"] = "text/css; charset=utf-8",
        ["pages.css"] = "text/css; charset=utf-8",
        ["FiraCode-Regular.woff2"] = "font/woff2",
        ["FiraCode-Medium.woff2"] = "font/woff2",
        ["FiraCode-SemiBold.woff2"] = "font/woff2"
    };

    public static void MapServerPages(this IEndpointRouteBuilder app) {
        app.MapGet(AssetsPath + "/{file}", Asset);
        app.MapGet("/" + DonePath, (AppConfig config) => Message(config, "Signed in",
            "You can close this tab and go back to your MCP client.", tone: "success"));
        app.MapGet("/" + FailedPath, (AppConfig config) => Message(config, "Sign-in not completed",
            "Restart your MCP client to try again.", tone: "error"));
    }

    internal static IResult SignIn(
        AppConfig config, string state, string requester, string? error = null, string? email = null, bool offerPassword = true) =>
        Render<SignInPage>(config, new() {
            [nameof(SignInPage.Tenant)] = config.ConnectSecure.Tenant,
            [nameof(SignInPage.Requester)] = requester,
            [nameof(SignInPage.Action)] = AppConfigRuntime.ResolveAuthBaseUrl(config) + "/signin/local",
            [nameof(SignInPage.State)] = state,
            [nameof(SignInPage.PortalSignInUrl)] = SignInEndpoints.PortalSignInUrl(config, state),
            [nameof(SignInPage.ApiKeySignInUrl)] = SignInEndpoints.ApiKeySignInUrl(config, state),
            [nameof(SignInPage.OfferPassword)] = offerPassword,
            [nameof(SignInPage.Email)] = email,
            [nameof(SignInPage.Error)] = error
        });

    internal static IResult ApiKeySignIn(AppConfig config, string state, string requester, string? error = null, string? clientId = null) =>
        Render<ApiKeySignInPage>(config, new() {
            [nameof(ApiKeySignInPage.Tenant)] = config.ConnectSecure.Tenant,
            [nameof(ApiKeySignInPage.Requester)] = requester,
            [nameof(ApiKeySignInPage.PasswordUrl)] = SignInEndpoints.SignInUrl(config, state),
            [nameof(ApiKeySignInPage.Action)] = AppConfigRuntime.ResolveAuthBaseUrl(config) + "/signin/key",
            [nameof(ApiKeySignInPage.State)] = state,
            [nameof(ApiKeySignInPage.ClientId)] = clientId,
            [nameof(ApiKeySignInPage.Error)] = error
        });

    internal static IResult PortalSignIn(AppConfig config, string state, string requester, string codeUrl, string? error = null) =>
        Render<PortalSignInPage>(config, new() {
            [nameof(PortalSignInPage.Tenant)] = config.ConnectSecure.Tenant,
            [nameof(PortalSignInPage.Requester)] = requester,
            [nameof(PortalSignInPage.PortalUrl)] = config.ConnectSecure.PortalUrl,
            [nameof(PortalSignInPage.CodeUrl)] = codeUrl,
            [nameof(PortalSignInPage.PasswordUrl)] = SignInEndpoints.SignInUrl(config, state),
            [nameof(PortalSignInPage.Action)] = AppConfigRuntime.ResolveAuthBaseUrl(config) + "/signin/portal",
            [nameof(PortalSignInPage.State)] = state,
            [nameof(PortalSignInPage.Error)] = error
        });

    internal static IResult Status(AppConfig config, bool authenticated, string loginUrl) =>
        Render<StatusPage>(config, new() {
            [nameof(StatusPage.Authenticated)] = authenticated,
            [nameof(StatusPage.LoginUrl)] = loginUrl,
            [nameof(StatusPage.ApiUrl)] = config.ConnectSecure.Url
        });

    internal static IResult Message(
        AppConfig config, string title, string message, int status = StatusCodes.Status200OK, string? tone = null) =>
        Render<MessagePage>(config, new() {
            [nameof(MessagePage.Title)] = title,
            [nameof(MessagePage.Message)] = message,
            [nameof(MessagePage.Tone)] = tone
        }, status);

    private static RazorComponentResult<TPage> Render<TPage>(
        AppConfig config, Dictionary<string, object?> parameters, int status = StatusCodes.Status200OK) where TPage : IComponent {
        var basePath = new Uri(AppConfigRuntime.ResolveAuthBaseUrl(config)).AbsolutePath.TrimEnd('/');
        parameters[nameof(ServerPage.AssetsPath)] = basePath + AssetsPath;
        return new RazorComponentResult<TPage>(parameters) { StatusCode = status };
    }

    private static IResult Asset(string file, HttpContext context) {
        if (!Assets.TryGetValue(file, out var contentType)) {
            return Results.NotFound();
        }
        context.Response.Headers.CacheControl = "public, max-age=3600";
        context.Response.Headers.Remove("Pragma");
        return Results.Stream(typeof(ServerPages).Assembly.GetManifestResourceStream("ConnectSecureMcp.web." + file)!, contentType);
    }
}
