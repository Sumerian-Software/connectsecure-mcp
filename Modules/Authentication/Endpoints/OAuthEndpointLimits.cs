namespace ConnectSecureMcp.Modules.Authentication.Endpoints;

internal static class OAuthEndpointLimits {
    /// <summary>Largest body accepted by the endpoints that anyone can call without signing in.</summary>
    internal const int MaxBodyBytes = 64 * 1024;
}
