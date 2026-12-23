using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.ConnectSecure.SignIn;

namespace ConnectSecureMcp.Modules.Authentication.Models;

/// <summary>
/// Tracks a pending sign-in: the MCP client's redirect and PKCE details, and the failed attempts so far.
/// </summary>
internal sealed record PendingAuth : IExpiring {
    public required string ClientRedirectUri { get; init; }
    public string? ClientState { get; init; }
    public required string ClientCodeChallenge { get; init; }
    public required string ClientCode { get; init; }
    public required long Expires { get; init; }
    public bool IsDirectLogin { get; init; }
    /// <summary>OAuth client_id of the requesting MCP client (DCR-issued).</summary>
    public string? ClientId { get; init; }
    /// <summary>RFC 8707 resource indicator bound at authorize time.</summary>
    public string? Resource { get; init; }
    public int FailedAttempts { get; init; }
    /// <summary>Set once the user chooses to sign in at ConnectSecure and paste the result back.</summary>
    public PortalSignIn? Portal { get; init; }
}
