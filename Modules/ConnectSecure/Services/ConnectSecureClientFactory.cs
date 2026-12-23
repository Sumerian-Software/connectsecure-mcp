using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.SignIn;

namespace ConnectSecureMcp.Modules.ConnectSecure.Services;

/// <summary>
/// Creates a <see cref="ConnectSecureClient"/> for the caller: the MCP session's credential in HTTP mode,
/// the default session in stdio mode, or CS_API_KEY in stdio mode when no one has signed in.
/// </summary>
public class ConnectSecureClientFactory {
    internal const string HttpClientName = "connectsecure";

    private readonly ConnectSecureSettings _settings;
    private readonly McpAuthenticationService _authService;
    private readonly ITokenStore _tokenStorage;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ConnectSecureReadCache? _readCache;
    private readonly ConnectSecureSignIn _signIn;
    private readonly ConnectSecureSessionRefresher _refresher;

    internal ConnectSecureClientFactory(
        ConnectSecureSettings settings,
        McpAuthenticationService authService,
        ITokenStore tokenStorage,
        IHttpClientFactory httpClientFactory,
        ILoggerFactory loggerFactory,
        ConnectSecureSignIn signIn,
        ConnectSecureSessionRefresher refresher,
        ConnectSecureReadCache? readCache = null) {
        _settings = settings;
        _authService = authService;
        _tokenStorage = tokenStorage;
        _httpClientFactory = httpClientFactory;
        _loggerFactory = loggerFactory;
        _readCache = readCache;
        _signIn = signIn;
        _refresher = refresher;
    }

    /// <summary>Returns null when no authenticated session is available.</summary>
    public async Task<ConnectSecureClient?> CreateClientAsync(HttpContext? context, CancellationToken cancellationToken = default) {
        string? credential = null;
        string? sessionId = null;
        long? expiresAt = null;

        if (context != null) {
            credential = _authService.GetTokenFromContext(context);
            sessionId = _authService.GetSessionIdFromContext(context);
            expiresAt = _authService.GetTokenExpiryFromContext(context);

            if (string.IsNullOrEmpty(credential)) {
                var authHeader = context.Request.Headers.Authorization.ToString();
                if (authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) {
                    var entry = await _tokenStorage.GetTokenAsync(authHeader[7..], cancellationToken).ConfigureAwait(false);
                    if (entry != null) {
                        sessionId = entry.SessionId;
                        credential = entry.AccessToken;
                        expiresAt = entry.ExpiresAt;
                    }
                }
            }
        } else {
            var defaultSession = await _tokenStorage.GetDefaultTokenAsync(cancellationToken).ConfigureAwait(false);
            if (defaultSession is not null && SessionValidity.IsUsable(defaultSession)) {
                sessionId = defaultSession.SessionId;
                credential = defaultSession.AccessToken;
                expiresAt = defaultSession.ExpiresAt;
            } else if (_settings.UsesApiKey) {
                credential = ConnectSecureCredential.ApiKey(_settings.ApiKey!);
            }
        }

        if (string.IsNullOrEmpty(credential)) {
            return null;
        }

        var isKey = ConnectSecureCredential.IsApiKey(credential);
        if (isKey) {
            credential = await ServiceCredentialAsync(credential, cancellationToken).ConfigureAwait(false);
        } else if (sessionId is not null && expiresAt is { } expires && _refresher.IsDue(expires)) {
            var fresh = await _refresher.EnsureFreshAsync(sessionId, cancellationToken).ConfigureAwait(false);
            if (fresh is not null && context is not null) {
                _authService.StoreTokenInContext(context, fresh.AccessToken, fresh.RefreshToken ?? "", fresh.ExpiresAt);
            }
            credential = fresh?.AccessToken;
        }
        if (string.IsNullOrEmpty(credential)) {
            return null;
        }

        return new ConnectSecureClient(
            _settings,
            _httpClientFactory.CreateClient(HttpClientName),
            credential,
            sessionId,
            _loggerFactory.CreateLogger<ConnectSecureClient>(),
            _readCache,
            onRejected: () => RejectedAsync(credential, isKey ? null : sessionId));
    }

    private async Task<string?> ServiceCredentialAsync(string credential, CancellationToken cancellationToken) {
        try {
            return await _signIn.ServiceCredentialAsync(ConnectSecureCredential.Secret(credential), cancellationToken).ConfigureAwait(false);
        } catch (ConnectSecureSignInException ex) {
            throw new HttpRequestException(ex.Message, ex);
        }
    }

    /// <summary>Whether a 401 means the sign-in is over; false when ConnectSecure still accepts the session, so only this request was refused.</summary>
    private async Task<bool> RejectedAsync(string credential, string? sessionId) {
        if (sessionId is null) {
            _signIn.ForgetServiceCredential(credential);
            return false;
        }
        return await _refresher.EnsureFreshAsync(sessionId, CancellationToken.None, rejectedCredential: credential).ConfigureAwait(false) is null;
    }

    /// <summary>Throws <see cref="UnauthorizedAccessException"/> when no authenticated session is available.</summary>
    public async Task<ConnectSecureClient> CreateClientOrThrowAsync(HttpContext? context, CancellationToken cancellationToken = default) =>
        await CreateClientAsync(context, cancellationToken).ConfigureAwait(false)
        ?? throw new UnauthorizedAccessException("No authenticated ConnectSecure session");
}
