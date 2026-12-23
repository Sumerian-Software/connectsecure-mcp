using System.Net.Http.Headers;
using System.Text.Json;
using ConnectSecureMcp.Modules.Authentication.Services;

namespace ConnectSecureMcp.Modules.ConnectSecure.Services;

/// <summary>
/// The upstream credential a session holds: a user's ID token from the sign-in page, an API key
/// (tenant+client_id:client_secret), or the access token an API key was exchanged for.
/// Stored as one tagged string so the token stores keep a single access-token field.
/// </summary>
internal static class ConnectSecureCredential {
    private const string UserPrefix = "user:";
    private const string ApiKeyPrefix = "apikey:";
    private const string ServicePrefix = "service:";

    internal static string User(string idToken) => UserPrefix + idToken;

    internal static string ApiKey(string key) => ApiKeyPrefix + key;

    internal static string Service(string userId, string accessToken) => ServicePrefix + userId + ":" + accessToken;

    internal static string ServiceToken(string credential) => credential[ServicePrefix.Length..].Split(':', 2)[1];

    internal static bool IsApiKey(string credential) => credential.StartsWith(ApiKeyPrefix, StringComparison.Ordinal);

    internal static bool IsService(string credential) => credential.StartsWith(ServicePrefix, StringComparison.Ordinal);

    internal static string Secret(string credential) =>
        credential.StartsWith(UserPrefix, StringComparison.Ordinal) ? credential[UserPrefix.Length..]
        : IsApiKey(credential) ? credential[ApiKeyPrefix.Length..]
        : credential;

    internal static void Apply(HttpRequestMessage request, string credential) {
        ArgumentNullException.ThrowIfNull(request);
        if (IsApiKey(credential)) {
            throw new InvalidOperationException("An API key must be exchanged for an access token before it is used.");
        }
        string? userId;
        string token;
        if (IsService(credential)) {
            userId = credential[ServicePrefix.Length..].Split(':', 2)[0];
            token = ServiceToken(credential);
        } else {
            token = Secret(credential);
            var claims = JwtClaimsReader.TryReadClaims(token);
            userId = Claim(claims, "sub");
            if (ConnectSecureIdentity.TenantIds(claims) is [var tenant, ..]) {
                request.Headers.Add("X-TENANT-ID", tenant);
            }
        }
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (!string.IsNullOrEmpty(userId)) {
            request.Headers.Add("X-USER-ID", userId);
        }
    }

    internal static string? Claim(IReadOnlyDictionary<string, JsonElement>? claims, string name) =>
        claims is not null && claims.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}

/// <summary>Reads the tenant and roles ConnectSecure's identity provider puts in an ID token.</summary>
internal static class ConnectSecureIdentity {
    internal const string RolesClaim = "urn:zitadel:iam:org:project:roles";

    internal static IReadOnlyList<string> Roles(IReadOnlyDictionary<string, JsonElement>? claims) =>
        claims is not null && claims.TryGetValue(RolesClaim, out var roles) && roles.ValueKind == JsonValueKind.Object
            ? [.. roles.EnumerateObject().Select(r => r.Name)]
            : [];

    /// <summary>The tenants the user's roles are granted in: the claim maps each role to {tenant id: tenant domain}.</summary>
    internal static IReadOnlyList<string> TenantIds(IReadOnlyDictionary<string, JsonElement>? claims) =>
        claims is not null && claims.TryGetValue(RolesClaim, out var roles) && roles.ValueKind == JsonValueKind.Object
            ? [.. roles.EnumerateObject()
                .Where(r => r.Value.ValueKind == JsonValueKind.Object)
                .SelectMany(r => r.Value.EnumerateObject().Select(t => t.Name))
                .Distinct(StringComparer.Ordinal)]
            : [];
}
