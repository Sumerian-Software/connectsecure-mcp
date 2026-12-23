using System.Collections.Concurrent;
using ConnectSecureMcp.Modules.Authentication.Models;
using ConnectSecureMcp.Modules.Authentication.Services;

namespace ConnectSecureMcp.Modules.ConnectSecure.SignIn;

/// <summary>Keeps a session's ConnectSecure ID token fresh. Refresh tokens rotate, so each one may be redeemed only once.</summary>
internal sealed class ConnectSecureSessionRefresher(ConnectSecureSignIn signIn, ITokenStore tokens, TimeProvider time) {
    internal static readonly TimeSpan Margin = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan OtherReplicaWait = TimeSpan.FromSeconds(2);

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);

    internal bool IsDue(long expiresAt) => expiresAt <= time.GetUtcNow().Add(Margin).ToUnixTimeMilliseconds();

    /// <summary>The session with a usable ID token, or null when the user has to sign in again.</summary>
    internal async Task<UserTokenEntry?> EnsureFreshAsync(
        string sessionId, CancellationToken cancellationToken, string? rejectedCredential = null) {
        bool NeedsRefresh(UserTokenEntry s) => IsDue(s.ExpiresAt) || s.AccessToken == rejectedCredential;
        bool IsUnusable(UserTokenEntry s) => IsExpired(s) || s.AccessToken == rejectedCredential;

        var gate = _locks.GetOrAdd(sessionId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            var session = await tokens.GetSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
            if (session is null || !NeedsRefresh(session)) {
                return session;
            }
            if (string.IsNullOrEmpty(session.RefreshToken) || signIn.RenewalNotAllowed) {
                return IsUnusable(session) ? await EndAsync(sessionId).ConfigureAwait(false) : session;
            }

            ConnectSecureLogin? login;
            try {
                // Not cancelled with the call: once ConnectSecure has rotated the token, the new one must be saved.
                login = await signIn.RefreshAsync(session.RefreshToken, session.Principal ?? "", CancellationToken.None).ConfigureAwait(false);
            } catch (ConnectSecureSignInException) when (!IsExpired(session)) {
                return session;
            } catch (ConnectSecureSignInException ex) {
                throw new HttpRequestException(ex.Message, ex);
            }
            if (login is null && signIn.RenewalNotAllowed) {
                return IsUnusable(session) ? await EndAsync(sessionId).ConfigureAwait(false) : session;
            }
            if (login is null) {
                await Task.Delay(OtherReplicaWait, time, cancellationToken).ConfigureAwait(false);
                var current = await tokens.GetSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
                if (current is not null && !NeedsRefresh(current)) {
                    return current;
                }
                return IsUnusable(session) ? await EndAsync(sessionId).ConfigureAwait(false) : session;
            }
            await tokens.UpdateSessionTokensAsync(sessionId, login.Credential, login.Refresh, login.ExpiresAt).ConfigureAwait(false);
            return session with { AccessToken = login.Credential, RefreshToken = login.Refresh, ExpiresAt = login.ExpiresAt };
        } finally {
            gate.Release();
            if (_locks.Count > 5000) {
                _locks.TryRemove(sessionId, out _);
            }
        }
    }

    private async Task<UserTokenEntry?> EndAsync(string sessionId) {
        await tokens.InvalidateSessionAsync(sessionId).ConfigureAwait(false);
        return null;
    }

    private bool IsExpired(UserTokenEntry session) => session.ExpiresAt <= time.GetUtcNow().ToUnixTimeMilliseconds();
}
