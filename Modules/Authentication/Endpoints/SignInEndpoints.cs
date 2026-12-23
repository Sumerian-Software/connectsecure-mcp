using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
using ConnectSecureMcp.Modules.Authentication.Models;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.SignIn;
using ConnectSecureMcp.Modules.Web;

namespace ConnectSecureMcp.Modules.Authentication.Endpoints;

/// <summary>
/// Browser sign-in to ConnectSecure: an email, password and two-factor form that <see cref="ConnectSecureSignIn"/> uses to sign
/// in to ConnectSecure as the user, a sign-in at ConnectSecure whose resulting address the user pastes back, or the user's API key.
/// Passwords are never kept: a session holds the resulting tokens, or the API key.
/// </summary>
internal static class SignInEndpoints {
    internal const long PendingLifetimeMs = 10 * 60 * 1000;

    public static void MapSignIn(this IEndpointRouteBuilder app) {
        app.MapGet("/signin", Page).RequireRateLimiting("oauth");
        app.MapPost("/signin/local", Local).DisableAntiforgery().WithMetadata(new RequestSizeLimitAttribute(OAuthEndpointLimits.MaxBodyBytes)).RequireRateLimiting(LocalSignInRateLimitPolicy);
        app.MapGet("/signin/key", ApiKeyPage).RequireRateLimiting("oauth");
        app.MapPost("/signin/key", ApiKey).DisableAntiforgery().WithMetadata(new RequestSizeLimitAttribute(OAuthEndpointLimits.MaxBodyBytes)).RequireRateLimiting(LocalSignInRateLimitPolicy);
        app.MapGet("/signin/portal", PortalPage).RequireRateLimiting("oauth");
        app.MapPost("/signin/portal", Portal).DisableAntiforgery().WithMetadata(new RequestSizeLimitAttribute(OAuthEndpointLimits.MaxBodyBytes)).RequireRateLimiting(LocalSignInRateLimitPolicy);
    }

    internal static string NewState() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLower(CultureInfo.InvariantCulture);

    internal static string SignInUrl(AppConfig config, string state) =>
        $"{AppConfigRuntime.ResolveAuthBaseUrl(config)}/signin?state={Uri.EscapeDataString(state)}";

    internal static string PortalSignInUrl(AppConfig config, string state) =>
        $"{AppConfigRuntime.ResolveAuthBaseUrl(config)}/signin/portal?state={Uri.EscapeDataString(state)}";

    internal static string ApiKeySignInUrl(AppConfig config, string state) =>
        $"{AppConfigRuntime.ResolveAuthBaseUrl(config)}/signin/key?state={Uri.EscapeDataString(state)}";

    private static IResult ApiKeyPage(AppConfig config, IOAuthFlowStore flowStore, [FromQuery] string? state) =>
        TryPeek(flowStore, state, out var pending)
            ? ServerPages.ApiKeySignIn(config, state!, Requester(pending))
            : Expired(config);

    private static async Task<IResult> Page(
        AppConfig config, IOAuthFlowStore flowStore, ConnectSecureSignIn signIn, [FromQuery] string? state, CancellationToken cancellationToken) =>
        TryPeek(flowStore, state, out var pending)
            ? ServerPages.SignIn(config, state!, Requester(pending),
                offerPassword: !await signIn.TenantUsesSsoAsync(cancellationToken).ConfigureAwait(false))
            : Expired(config);

    private static IResult Expired(AppConfig config) => ServerPages.Message(config, "Sign-in expired",
        "Start again from your MCP client: reconnect the ConnectSecure connector.", StatusCodes.Status400BadRequest);

    /// <summary>Where the sign-in will hand its access: shown so a user can spot a sign-in link someone else started.</summary>
    internal static string Requester(PendingAuth pending) =>
        Uri.TryCreate(pending.ClientRedirectUri, UriKind.Absolute, out var uri) ? uri.Authority : pending.ClientRedirectUri;

    private static async Task<IResult> Local(
        AppConfig config,
        LocalSignInThrottle throttle,
        IOAuthFlowStore flowStore,
        ITokenStore tokenStore,
        ConnectSecureSignIn signIn,
        ILogger<SignInMarker> logger,
        [FromForm] string? state,
        [FromForm] string? username,
        [FromForm] string? password,
        [FromForm] string? totp,
        CancellationToken cancellationToken) {
        if (!TryTake(flowStore, state, out var pending)) {
            return Expired(config);
        }
        var requester = Requester(pending);
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) {
            flowStore.AddPending(state!, pending);
            return ServerPages.SignIn(config, state!, requester, "Enter your ConnectSecure email and password.", username);
        }
        var user = username.Trim();
        return await AttemptAsync(config, throttle, flowStore, tokenStore, logger, state!, pending, user,
            () => signIn.LoginAsync(user, password, totp, cancellationToken),
            error => ServerPages.SignIn(config, state!, requester, error, user)).ConfigureAwait(false);
    }

    private static async Task<IResult> ApiKey(
        AppConfig config,
        LocalSignInThrottle throttle,
        IOAuthFlowStore flowStore,
        ITokenStore tokenStore,
        ConnectSecureSignIn signIn,
        ILogger<SignInMarker> logger,
        [FromForm] string? state,
        [FromForm] string? client_id,
        [FromForm] string? client_secret,
        CancellationToken cancellationToken) {
        if (!TryTake(flowStore, state, out var pending)) {
            return Expired(config);
        }
        var requester = Requester(pending);
        if (string.IsNullOrWhiteSpace(client_id) || string.IsNullOrWhiteSpace(client_secret)) {
            flowStore.AddPending(state!, pending);
            return ServerPages.ApiKeySignIn(config, state!, requester, "Enter the API key's client ID and secret.", client_id);
        }
        var id = client_id.Trim();
        return await AttemptAsync(config, throttle, flowStore, tokenStore, logger, state!, pending, "api-key:" + id,
            () => signIn.LoginWithApiKeyAsync(id, client_secret.Trim(), cancellationToken),
            error => ServerPages.ApiKeySignIn(config, state!, requester, error, id)).ConfigureAwait(false);
    }

    private static async Task<IResult> AttemptAsync(
        AppConfig config,
        LocalSignInThrottle throttle,
        IOAuthFlowStore flowStore,
        ITokenStore tokenStore,
        ILogger<SignInMarker> logger,
        string state,
        PendingAuth pending,
        string account,
        Func<Task<ConnectSecureLogin>> login,
        Func<string, IResult> retry) {
        if (!throttle.TryReserve(account)) {
            logger.LogWarning("Local sign-in throttled for an account | state={StateHint}", SecretRedactor.Hint(state));
            flowStore.AddPending(state, pending);
            return retry("Too many failed sign-ins for this account. Wait 15 minutes and try again.");
        }
        try {
            var result = await login().ConfigureAwait(false);
            throttle.Succeeded(account);
            logger.LogInformation("Local sign-in OK | state={StateHint}", SecretRedactor.Hint(state));
            return await SignInCompletion.CompleteAsync(pending, result, tokenStore, flowStore, logger).ConfigureAwait(false);
        } catch (ConnectSecureSignInException ex) {
            logger.LogWarning("Local sign-in refused | code={Code}", ex.Code);
            // Only a wrong password or code is a guess; a ConnectSecure throttle or missing code must not lock the user out.
            if (ex.Code is not ("bad_credentials" or "bad_totp")) {
                throttle.Refund(account);
                flowStore.AddPending(state, pending);
                return retry(ex.Message);
            }
            var next = AfterFailedAttempt(pending);
            if (next.FailedAttempts >= MaxLocalAttempts) {
                return ServerPages.Message(config, "Sign-in stopped",
                    "Too many failed attempts for this sign-in. Start again from your MCP client.",
                    StatusCodes.Status400BadRequest, "error");
            }
            flowStore.AddPending(state, next);
            return retry(ex.Message);
        } catch (HttpRequestException) {
            throttle.Refund(account);
            flowStore.AddPending(state, pending);
            return retry("ConnectSecure could not be reached. Try again.");
        }
    }

    private static async Task<IResult> PortalPage(
        AppConfig config, IOAuthFlowStore flowStore, ConnectSecureSignIn signIn, [FromQuery] string? state, CancellationToken cancellationToken) {
        if (!TryPeek(flowStore, state, out var pending)) {
            return Expired(config);
        }
        if (pending.Portal is null) {
            PortalSignIn started;
            try {
                started = await signIn.StartPortalSignInAsync(cancellationToken).ConfigureAwait(false);
            } catch (ConnectSecureSignInException ex) {
                return ServerPages.SignIn(config, state!, Requester(pending), ex.Message,
                    offerPassword: !await signIn.TenantUsesSsoAsync(cancellationToken).ConfigureAwait(false));
            }
            if (!TryTake(flowStore, state, out pending)) {
                return Expired(config);
            }
            pending = pending with { Portal = pending.Portal ?? started };
            flowStore.AddPending(state!, pending);
        }
        return ServerPages.PortalSignIn(config, state!, Requester(pending), signIn.PortalCodeUrl(pending.Portal));
    }

    private static async Task<IResult> Portal(
        AppConfig config,
        IOAuthFlowStore flowStore,
        ITokenStore tokenStore,
        ConnectSecureSignIn signIn,
        ILogger<SignInMarker> logger,
        [FromForm] string? state,
        [FromForm] string? address,
        CancellationToken cancellationToken) {
        if (!TryTake(flowStore, state, out var pending) || pending.Portal is not { } portal) {
            return Expired(config);
        }
        try {
            var login = await signIn.CompletePortalSignInAsync(portal, address, cancellationToken).ConfigureAwait(false);
            logger.LogInformation("Portal sign-in OK | state={StateHint}", SecretRedactor.Hint(state));
            return await SignInCompletion.CompleteAsync(pending, login, tokenStore, flowStore, logger).ConfigureAwait(false);
        } catch (ConnectSecureSignInException ex) {
            logger.LogWarning("Portal sign-in refused | code={Code}", ex.Code);
            flowStore.AddPending(state!, pending);
            return ServerPages.PortalSignIn(config, state!, Requester(pending), signIn.PortalCodeUrl(portal), ex.Message);
        }
    }

    private static bool TryPeek(IOAuthFlowStore flowStore, string? state, out PendingAuth pending) {
        if (!TryTake(flowStore, state, out pending)) {
            return false;
        }
        flowStore.AddPending(state!, pending);
        return true;
    }

    private static bool TryTake(IOAuthFlowStore flowStore, string? state, out PendingAuth pending) {
        pending = null!;
        if (string.IsNullOrEmpty(state) || !flowStore.TryRemovePending(state, out var found) || found is null) {
            return false;
        }
        if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() > found.Expires) {
            return false;
        }
        pending = found;
        return true;
    }

    internal const int MaxLocalAttempts = 5;
    internal const string LocalSignInRateLimitPolicy = "signin-local";

    private static PendingAuth AfterFailedAttempt(PendingAuth pending) => pending with { FailedAttempts = pending.FailedAttempts + 1 };

    internal sealed class SignInMarker { }
}

internal static class SignInCompletion {
    internal static async Task<IResult> CompleteAsync(
        PendingAuth pending, ConnectSecureLogin login, ITokenStore tokenStore, IOAuthFlowStore flowStore, ILogger logger) {
        if (pending.IsDirectLogin) {
            var prior = await tokenStore.GetDefaultTokenAsync().ConfigureAwait(false);
            if (prior is not null) {
                await tokenStore.InvalidateSessionAsync(prior.SessionId).ConfigureAwait(false);
                logger.LogInformation("Direct login replaced prior session | prior={Hint}", SecretRedactor.Hint(prior.SessionId));
            }
            var issued = await tokenStore.CreateSessionAsync(login.Credential, login.Refresh, login.ExpiresAt, login.Principal, desktop: true).ConfigureAwait(false);
            logger.LogInformation("Direct login OK | mcpToken={Hint}", SecretRedactor.Hint(issued.AccessToken));
            return Results.Redirect(pending.ClientRedirectUri);
        }

        flowStore.AddCompleted(pending.ClientCode, new CompletedAuth {
            AccessToken = login.Credential,
            RefreshToken = login.Refresh,
            UpstreamExpiresAt = login.ExpiresAt,
            Principal = login.Principal,
            ClientCodeChallenge = pending.ClientCodeChallenge,
            ClientId = pending.ClientId,
            ClientRedirectUri = pending.ClientRedirectUri,
            Resource = pending.Resource,
            Expires = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + SignInEndpoints.PendingLifetimeMs
        });

        var redirectUri = new UriBuilder(pending.ClientRedirectUri);
        var query = System.Web.HttpUtility.ParseQueryString(redirectUri.Query);
        query["code"] = pending.ClientCode;
        if (!string.IsNullOrEmpty(pending.ClientState)) {
            query["state"] = pending.ClientState;
        }
        redirectUri.Query = query.ToString();

        logger.LogInformation("Sign-in complete | client={ClientId} codeHint={CodeHint}",
            SecretRedactor.Hint(pending.ClientId), SecretRedactor.Hint(pending.ClientCode));
        return Results.Redirect(redirectUri.ToString());
    }
}
