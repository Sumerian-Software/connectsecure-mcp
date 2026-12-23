using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ConnectSecureMcp.Modules.Common.Security;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.ConnectSecure.SignIn;

/// <summary>A finished sign-in. Refresh holds the refresh token with the client id it belongs to, as <see cref="ConnectSecureSignIn.RefreshAsync"/> takes it.</summary>
internal sealed record ConnectSecureLogin(string Credential, string Refresh, long ExpiresAt, string Principal);

internal sealed record ConnectSecureTenant(string ClientId, string TenantId, string PodId);

/// <summary>A sign-in the user completes in the ConnectSecure portal; only this server holds the verifier its code needs.</summary>
internal sealed record PortalSignIn(ConnectSecureTenant Tenant, string State, string Verifier);

internal sealed class ConnectSecureSignInException : Exception {
    public ConnectSecureSignInException() {
    }

    public ConnectSecureSignInException(string message) : base(message) {
    }

    public ConnectSecureSignInException(string message, Exception innerException) : base(message, innerException) {
    }

    public ConnectSecureSignInException(string message, string? code) : base(message) {
        Code = code;
    }

    public string? Code { get; }
}

/// <summary>
/// Signs a user in the way ConnectSecure's portal does: looks up the tenant's OAuth client by company name, then runs the
/// authorization-code flow with PKCE against its identity provider. The client allows neither other redirect URIs nor the
/// device grant, so this server either walks the login pages itself and takes the code from the redirect to the portal, or has the user
/// sign in there and paste the address the portal opened with.
/// </summary>
internal sealed class ConnectSecureSignIn {
    internal const string HttpClientName = "connectsecure-signin";
    internal const string TenantLookupPath = "/api/getPartner";
    internal const string AuthorizePath = "/oauth/v2/authorize";
    internal const string TokenPath = "/oauth/v2/token";
    internal const string RevokePath = "/oauth/v2/revoke";
    internal const string ServiceTokenPath = "/w/authorize";
    internal const string Scope = "openid profile email offline_access urn:zitadel:iam:user:resourceowner";

    private const string OrganizationScope = " urn:zitadel:iam:org:id:";

    private const int MaxHops = 20;
    private static readonly TimeSpan SsoCheckTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan SsoCheckLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan SsoCheckRetry = TimeSpan.FromMinutes(1);
    private const char RefreshSeparator = '|';
    private static readonly TimeSpan ServiceTokenFallbackLifetime = TimeSpan.FromMinutes(15);

    private readonly ConnectSecureSettings _settings;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _time;
    private readonly ILogger<ConnectSecureSignIn> _logger;
    private readonly ConcurrentDictionary<string, (string Credential, DateTimeOffset Expires)> _serviceTokens = new(StringComparer.Ordinal);

    private volatile SsoCheck? _ssoCheck;

    public ConnectSecureSignIn(
        ConnectSecureSettings settings, IHttpClientFactory httpClientFactory, ILogger<ConnectSecureSignIn> logger, TimeProvider? time = null) {
        _settings = settings;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        _time = time ?? TimeProvider.System;
    }

    internal static HttpMessageHandler CreateHandler() => new SocketsHttpHandler {
        AllowAutoRedirect = false,
        UseCookies = false
    };

    private HttpClient Client => _httpClientFactory.CreateClient(HttpClientName);

    private string Auth(string path) => _settings.AuthUrl + path;

    public async Task<ConnectSecureLogin> LoginAsync(string username, string password, string? totp, CancellationToken cancellationToken) {
        var tenant = await FindTenantAsync(cancellationToken).ConfigureAwait(false);
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var state = Base64Url(RandomNumberGenerator.GetBytes(16));
        var code = await WalkLoginPagesAsync(
            AuthorizeUrl(tenant.ClientId, state, verifier),
            state, username, password, totp, cancellationToken).ConfigureAwait(false);
        return await RedeemAsync(tenant, code, verifier, username, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Whether ConnectSecure offers an external identity provider for this tenant; false when that can't be checked.</summary>
    internal async Task<bool> TenantUsesSsoAsync(CancellationToken cancellationToken) {
        if (_ssoCheck is { } known && known.Expires > _time.GetUtcNow()) {
            return known.UsesSso;
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(SsoCheckTimeout);
        bool? usesSso = null;
        try {
            usesSso = await ReadTenantSsoAsync(timeout.Token).ConfigureAwait(false);
        } catch (Exception ex) when (ex is ConnectSecureSignInException or HttpRequestException or System.Text.RegularExpressions.RegexMatchTimeoutException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)) {
            _logger.LogWarning("Couldn't check whether this tenant uses SSO | error={Error}", ex.GetType().Name);
        }
        _ssoCheck = new SsoCheck(usesSso ?? false, _time.GetUtcNow() + (usesSso is null ? SsoCheckRetry : SsoCheckLifetime));
        return usesSso ?? false;
    }

    private async Task<bool?> ReadTenantSsoAsync(CancellationToken cancellationToken) {
        var tenant = await FindTenantAsync(cancellationToken).ConfigureAwait(false);
        var issuer = new Uri(_settings.AuthUrl);
        var cookies = new CookieContainer();
        // Providers are listed only on a login page scoped to the tenant's organization.
        var url = new Uri(AuthorizeUrl(tenant.ClientId, Base64Url(RandomNumberGenerator.GetBytes(16)),
            Base64Url(RandomNumberGenerator.GetBytes(32)), Scope + OrganizationScope + tenant.TenantId));
        for (var hop = 0; hop < MaxHops; hop++) {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            if (cookies.GetCookieHeader(url) is { Length: > 0 } cookieHeader) {
                request.Headers.Add("Cookie", cookieHeader);
            }
            using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
            StoreCookies(cookies, url, response);
            if (response.Headers.Location is { } location && (int)response.StatusCode is >= 300 and < 400) {
                var target = location.IsAbsoluteUri ? location : new Uri(url, location);
                if (!SameOrigin(target, issuer)) {
                    return IsRedirectUri(target) ? null : true;
                }
                url = target;
                continue;
            }
            return response.IsSuccessStatusCode
                ? LoginPageReader.OffersExternalProvider(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false))
                : null;
        }
        return null;
    }

    private sealed record SsoCheck(bool UsesSso, DateTimeOffset Expires);

    internal async Task<PortalSignIn> StartPortalSignInAsync(CancellationToken cancellationToken) {
        var tenant = await FindTenantAsync(cancellationToken).ConfigureAwait(false);
        return new PortalSignIn(tenant, Base64Url(RandomNumberGenerator.GetBytes(16)), Base64Url(RandomNumberGenerator.GetBytes(32)));
    }

    // The portal clears a code in the query as it loads, but leaves the fragment in the address bar.
    internal string PortalCodeUrl(PortalSignIn portal) =>
        AuthorizeUrl(portal.Tenant.ClientId, portal.State, portal.Verifier) + "&response_mode=fragment";

    internal async Task<ConnectSecureLogin> CompletePortalSignInAsync(PortalSignIn portal, string? address, CancellationToken cancellationToken) {
        var mark = address?.IndexOfAny(['#', '?']) ?? -1;
        var answer = System.Web.HttpUtility.ParseQueryString(mark < 0 ? "" : address![(mark + 1)..].Trim());
        if (answer["error"] is { Length: > 0 } error) {
            _logger.LogWarning("ConnectSecure refused the portal sign-in | error={Error}", SecretRedactor.Hint(error));
            throw new ConnectSecureSignInException("ConnectSecure refused the sign-in. Choose Get code to try again.", "refused");
        }
        if (answer["code"] is not { Length: > 0 } code) {
            throw new ConnectSecureSignInException(
                "That address has no sign-in code. Sign in to the portal first, choose Get code, then copy the whole address, including #code=.",
                "no_code");
        }
        if (!string.Equals(answer["state"], portal.State, StringComparison.Ordinal)) {
            throw new ConnectSecureSignInException("That address belongs to another sign-in. Choose Get code on this page and paste the new address.", "wrong_state");
        }
        return await RedeemAsync(portal.Tenant, code, portal.Verifier, "", cancellationToken).ConfigureAwait(false);
    }

    private async Task<ConnectSecureLogin> RedeemAsync(
        ConnectSecureTenant tenant, string code, string verifier, string fallbackPrincipal, CancellationToken cancellationToken) {
        var (ok, body) = await PostFormAsync(TokenPath, new Dictionary<string, string> {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _settings.RedirectUri,
            ["client_id"] = tenant.ClientId,
            ["code_verifier"] = verifier
        }, cancellationToken).ConfigureAwait(false);
        using var _ = body;
        if (!ok) {
            _logger.LogWarning("ConnectSecure refused the sign-in code | error={Error}", String(body.RootElement, "error") ?? "unknown");
            throw new ConnectSecureSignInException("ConnectSecure didn't accept the sign-in code. It may have expired or been used already. Try again.", "exchange_failed");
        }
        var login = ReadLogin(body.RootElement, tenant.ClientId, previousRefresh: null, fallbackPrincipal);
        var claims = JwtClaimsReader.TryReadClaims(ConnectSecureCredential.Secret(login.Credential));
        if (!ConnectSecureIdentity.TenantIds(claims).Contains(tenant.TenantId, StringComparer.Ordinal)) {
            await RevokeAsync(login.Refresh, cancellationToken).ConfigureAwait(false);
            throw new ConnectSecureSignInException("This account has no role in the ConnectSecure tenant this server is set up for.", "wrong_tenant");
        }
        return login;
    }

    /// <summary>True once ConnectSecure has said that this tenant's client may not use refresh tokens.</summary>
    internal bool RenewalNotAllowed { get; private set; }

    /// <summary>Redeems a session's refresh token; null when ConnectSecure no longer accepts it.</summary>
    public async Task<ConnectSecureLogin?> RefreshAsync(string refresh, string principal, CancellationToken cancellationToken) {
        var (clientId, token) = SplitRefresh(refresh);
        var (ok, body) = await PostFormAsync(TokenPath, new Dictionary<string, string> {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = token,
            ["client_id"] = clientId
        }, cancellationToken).ConfigureAwait(false);
        using var _ = body;
        if (!ok) {
            var error = String(body.RootElement, "error") ?? "unknown";
            if (error == "unauthorized_client") {
                RenewalNotAllowed = true;
                _logger.LogInformation("ConnectSecure doesn't let this tenant renew sign-ins, so people sign in again when their token expires");
            } else {
                _logger.LogWarning("ConnectSecure refused a token refresh | error={Error}", error);
            }
            return null;
        }
        return ReadLogin(body.RootElement, clientId, token, principal);
    }

    public async Task RevokeAsync(string? refresh, CancellationToken cancellationToken) {
        if (string.IsNullOrEmpty(refresh)) {
            return;
        }
        var (clientId, token) = SplitRefresh(refresh);
        try {
            var (ok, body) = await PostFormAsync(RevokePath, new Dictionary<string, string> {
                ["token"] = token,
                ["token_type_hint"] = "refresh_token",
                ["client_id"] = clientId
            }, cancellationToken).ConfigureAwait(false);
            body.Dispose();
            if (!ok) {
                _logger.LogWarning("ConnectSecure refused to revoke a refresh token");
            }
        } catch (ConnectSecureSignInException ex) {
            _logger.LogWarning("Refresh token not revoked | code={Code}", ex.Code);
        }
    }

    /// <summary>Checks a user's API key with ConnectSecure. The key always gets this server's tenant, so another tenant's key can't sign in.</summary>
    public async Task<ConnectSecureLogin> LoginWithApiKeyAsync(string clientId, string clientSecret, CancellationToken cancellationToken) {
        if (clientId.Any(c => c is '+' or ':' || char.IsWhiteSpace(c) || char.IsControl(c))) {
            throw new ConnectSecureSignInException(
                "Enter only the client ID, without the company name or the secret.", "bad_client_id");
        }
        var key = $"{_settings.Tenant}+{clientId}:{clientSecret}";
        var service = await ServiceCredentialAsync(key, cancellationToken).ConfigureAwait(false)
            ?? throw new ConnectSecureSignInException("ConnectSecure rejected the client ID or secret.", "bad_credentials");
        var claims = JwtClaimsReader.TryReadClaims(ConnectSecureCredential.ServiceToken(service));
        return new ConnectSecureLogin(
            ConnectSecureCredential.ApiKey(key), "", (_time.GetUtcNow() + TokenLifetime.SessionMaxAge).ToUnixTimeMilliseconds(),
            ConnectSecureCredential.Claim(claims, "email") ?? "API key " + clientId);
    }

    /// <summary>Exchanges an API key for the short-lived credential requests are sent with; null when ConnectSecure refuses it.</summary>
    public async Task<string?> ServiceCredentialAsync(string apiKey, CancellationToken cancellationToken) {
        var cacheKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(apiKey)));
        var now = _time.GetUtcNow();
        if (_serviceTokens.TryGetValue(cacheKey, out var cached) && cached.Expires > now) {
            return cached.Credential;
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, _settings.Url.TrimEnd('/') + ServiceTokenPath);
        request.Headers.Add("Client-Auth-Token", Convert.ToBase64String(Encoding.UTF8.GetBytes(apiKey)));
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        if ((int)response.StatusCode is 429 or >= 500) {
            _logger.LogWarning("ConnectSecure didn't check the API key | status={Status}", (int)response.StatusCode);
            throw new ConnectSecureSignInException(
                $"ConnectSecure answered {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)} when checking the API key. Try again shortly.", "unreachable");
        }
        using var body = await ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
        var data = body.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty("data", out var d) ? d : body.RootElement;
        if (!response.IsSuccessStatusCode || String(data, "access_token") is not { } token || String(data, "user_id") is not { } userId) {
            _logger.LogWarning("ConnectSecure refused the API key | status={Status}", (int)response.StatusCode);
            return null;
        }
        var expires = ExpiryClaim(token) is { } at ? at - TimeSpan.FromMinutes(1) : now + ServiceTokenFallbackLifetime;
        var credential = ConnectSecureCredential.Service(userId, token);
        _serviceTokens[cacheKey] = (credential, expires);
        return credential;
    }

    internal void ForgetServiceCredential(string credential) {
        foreach (var key in _serviceTokens.Where(t => t.Value.Credential == credential).Select(t => t.Key).ToList()) {
            _serviceTokens.TryRemove(key, out _);
        }
    }

    internal async Task<ConnectSecureTenant> FindTenantAsync(CancellationToken cancellationToken) {
        using var request = new HttpRequestMessage(HttpMethod.Post, _settings.ConfigUrl.TrimEnd('/') + TenantLookupPath) {
            Content = JsonContent.Create(new { company = _settings.Tenant })
        };
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        using var body = await ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
        var root = body.RootElement;
        if (!response.IsSuccessStatusCode || root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("message", out var message) || String(message, "client_id") is not { } clientId ||
            Text(message, "tenant_id") is not { } tenantId || Text(message, "pod_id") is not { } podId) {
            throw new ConnectSecureSignInException(
                "ConnectSecure doesn't know this server's tenant. Set CS_TENANT to the company name you type on the ConnectSecure portal's sign-in page.",
                "unknown_tenant");
        }
        if (!string.Equals(podId.Trim(), _settings.PodId, StringComparison.OrdinalIgnoreCase)) {
            throw new ConnectSecureSignInException(
                $"This tenant is on {podId.Trim().ToLowerInvariant()}, but CS_URL points at {_settings.PodId}. Correct CS_URL.", "wrong_pod");
        }
        return new ConnectSecureTenant(clientId, tenantId, podId);
    }

    private string AuthorizeUrl(string clientId, string state, string verifier, string scope = Scope) {
        var query = new Dictionary<string, string> {
            ["client_id"] = clientId,
            ["redirect_uri"] = _settings.RedirectUri,
            ["response_type"] = "code",
            ["scope"] = scope,
            ["state"] = state,
            ["code_challenge"] = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["code_challenge_method"] = "S256"
        };
        return Auth(AuthorizePath) + "?" + string.Join('&', query.Select(q => $"{q.Key}={Uri.EscapeDataString(q.Value)}"));
    }

    private async Task<string> WalkLoginPagesAsync(
        string authorizeUrl, string state, string username, string password, string? totp, CancellationToken cancellationToken) {
        var cookies = new CookieContainer();
        var issuer = new Uri(_settings.AuthUrl);
        var url = new Uri(authorizeUrl);
        LoginForm? submit = null;
        Dictionary<string, string>? fields = null;
        var submitted = new HashSet<LoginStep>();

        for (var hop = 0; hop < MaxHops; hop++) {
            using var request = new HttpRequestMessage(submit is null ? HttpMethod.Get : HttpMethod.Post, url);
            if (submit is not null) {
                request.Content = new FormUrlEncodedContent(fields!);
                request.Headers.Add("Origin", issuer.GetLeftPart(UriPartial.Authority));
                request.Headers.Referrer = issuer;
            }
            if (cookies.GetCookieHeader(url) is { Length: > 0 } cookieHeader) {
                request.Headers.Add("Cookie", cookieHeader);
            }
            using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
            StoreCookies(cookies, url, response);

            if (response.Headers.Location is { } location && (int)response.StatusCode is >= 300 and < 400) {
                var target = location.IsAbsoluteUri ? location : new Uri(url, location);
                if (IsRedirectUri(target)) {
                    return ReadCode(target, state);
                }
                if (!SameOrigin(target, issuer)) {
                    throw new ConnectSecureSignInException(
                        "This account signs in through an external identity provider (SSO). Choose Sign in at ConnectSecure below.",
                        "sso_account");
                }
                (url, submit, fields) = (target, null, null);
                continue;
            }
            if ((int)response.StatusCode == 429) {
                throw new ConnectSecureSignInException("ConnectSecure is throttling sign-in attempts. Wait a minute and try again.", "throttled");
            }
            var html = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var form = LoginPageReader.Read(html);
            _logger.LogDebug("ConnectSecure login page | status={Status} answered={Answered}", (int)response.StatusCode, submitted.Count);
            var step = form?.Step ?? LoginStep.Unknown;
            var value = Answer(step, submitted.Contains(step), username, password, totp);
            submitted.Add(step);

            var action = new Uri(url, form!.Action);
            if (!SameOrigin(action, issuer)) {
                throw Unexpected();
            }
            fields = new Dictionary<string, string>(form.Hidden, StringComparer.Ordinal) { [value.Field] = value.Value };
            (url, submit) = (action, form);
        }
        throw Unexpected();
    }

    /// <summary>What to enter on a login page; a page that comes back after it was answered means the answer was wrong.</summary>
    private static (string Field, string Value) Answer(LoginStep step, bool alreadyAnswered, string username, string password, string? totp) => step switch {
        LoginStep.Username when alreadyAnswered => throw new ConnectSecureSignInException("ConnectSecure rejected the email or password.", "bad_credentials"),
        LoginStep.Username => ("loginName", username),
        LoginStep.Password when alreadyAnswered => throw new ConnectSecureSignInException("ConnectSecure rejected the email or password.", "bad_credentials"),
        LoginStep.Password => ("password", password),
        LoginStep.Code when alreadyAnswered => throw new ConnectSecureSignInException("ConnectSecure rejected the two-factor code.", "bad_totp"),
        LoginStep.Code when string.IsNullOrWhiteSpace(totp) => throw new ConnectSecureSignInException(
            "Enter the six-digit code from your authenticator app.", "totp_required"),
        LoginStep.Code => ("code", totp.Trim()),
        LoginStep.Setup => throw new ConnectSecureSignInException(
            "ConnectSecure wants this account to finish its setup (a new password or two-factor). Sign in to the ConnectSecure portal once, then try again.",
            "setup_required"),
        _ => throw Unexpected()
    };

    private static ConnectSecureSignInException Unexpected() => new(
        "ConnectSecure showed a sign-in page this server doesn't recognise. Choose Sign in at ConnectSecure below, which also works with passkeys and security keys.",
        "unexpected_page");

    private bool IsRedirectUri(Uri target) =>
        string.Equals(target.GetLeftPart(UriPartial.Path), _settings.RedirectUri, StringComparison.OrdinalIgnoreCase);

    private string ReadCode(Uri target, string state) {
        var query = System.Web.HttpUtility.ParseQueryString(target.Query);
        if (query["error"] is { Length: > 0 } error) {
            _logger.LogWarning("ConnectSecure refused the sign-in | error={Error}", LogValue.Clean(error));
            throw new ConnectSecureSignInException("ConnectSecure refused the sign-in. Try again, or sign in to the ConnectSecure portal to see why.", "refused");
        }
        return query["code"] is { Length: > 0 } code && string.Equals(query["state"], state, StringComparison.Ordinal)
            ? code
            : throw Unexpected();
    }

    private static bool SameOrigin(Uri a, Uri b) =>
        string.Equals(a.GetLeftPart(UriPartial.Authority), b.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);

    private static void StoreCookies(CookieContainer cookies, Uri url, HttpResponseMessage response) {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) {
            return;
        }
        foreach (var header in values) {
            var pair = header.Split(';', 2)[0];
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            if (eq > 0) {
                cookies.Add(new Cookie(pair[..eq].Trim(), pair[(eq + 1)..].Trim(), "/", url.Host) { Secure = url.Scheme == Uri.UriSchemeHttps });
            }
        }
    }

    private static ConnectSecureLogin ReadLogin(JsonElement body, string clientId, string? previousRefresh, string fallbackPrincipal) {
        var idToken = String(body, "id_token")
            ?? throw new ConnectSecureSignInException("ConnectSecure returned no ID token.", "exchange_failed");
        var claims = JwtClaimsReader.TryReadClaims(idToken);
        if (ConnectSecureCredential.Claim(claims, "sub") is null || ExpiryClaim(idToken) is not { } expires) {
            throw new ConnectSecureSignInException("ConnectSecure returned an ID token this server can't read.", "exchange_failed");
        }
        var refresh = String(body, "refresh_token") ?? previousRefresh;
        return new ConnectSecureLogin(
            ConnectSecureCredential.User(idToken),
            refresh is null ? "" : clientId + RefreshSeparator + refresh,
            expires.ToUnixTimeMilliseconds(),
            ConnectSecureCredential.Claim(claims, "email") ?? fallbackPrincipal);
    }

    private static (string ClientId, string Token) SplitRefresh(string refresh) {
        var parts = refresh.Split(RefreshSeparator, 2);
        return parts.Length == 2 ? (parts[0], parts[1]) : ("", refresh);
    }

    private static DateTimeOffset? ExpiryClaim(string jwt) =>
        JwtClaimsReader.TryReadClaims(jwt) is { } claims && claims.TryGetValue("exp", out var exp) && exp.TryGetInt64(out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    private async Task<(bool Ok, JsonDocument Body)> PostFormAsync(string path, Dictionary<string, string> form, CancellationToken cancellationToken) {
        using var request = new HttpRequestMessage(HttpMethod.Post, Auth(path)) { Content = new FormUrlEncodedContent(form) };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        if ((int)response.StatusCode is 429 or >= 500) {
            throw new ConnectSecureSignInException(
                $"ConnectSecure's sign-in service answered {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}. Try again shortly.", "unreachable");
        }
        return (response.IsSuccessStatusCode, await ReadJsonAsync(response, cancellationToken).ConfigureAwait(false));
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken) {
        var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        try {
            return JsonDocument.Parse(string.IsNullOrWhiteSpace(text) ? "null" : text);
        } catch (JsonException) {
            return JsonDocument.Parse("null");
        }
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        try {
            return await Client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is HttpRequestException || (ex is TaskCanceledException && !cancellationToken.IsCancellationRequested)) {
            _logger.LogWarning("ConnectSecure didn't answer during sign-in | path={Path} error={Error}", request.RequestUri?.AbsolutePath, ex.GetType().Name);
            throw new ConnectSecureSignInException("ConnectSecure didn't answer. Check that this server can reach it, then try again.", "unreachable");
        }
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string? String(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static string? Text(JsonElement element, string name) =>
        String(element, name) ?? (element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetRawText()
            : null);
}
