using ConnectSecureMcp.Modules.Authentication.Services;

namespace ConnectSecureMcp.Modules.Authentication.Models;

/// <summary>
/// A finished ConnectSecure sign-in waiting behind a short-lived authorization code.
/// </summary>
internal sealed class CompletedAuth : IExpiring {
    public required string AccessToken { get; init; }
    public required string RefreshToken { get; init; }
    /// <summary>Unix ms when the ConnectSecure credential expires unless used.</summary>
    public required long UpstreamExpiresAt { get; init; }
    public string? Principal { get; init; }
    public required string ClientCodeChallenge { get; init; }
    public required long Expires { get; init; }
    public string? ClientId { get; init; }
    public string? ClientRedirectUri { get; init; }
    /// <summary>RFC 8707 resource indicator bound at authorize time.</summary>
    public string? Resource { get; init; }
}
