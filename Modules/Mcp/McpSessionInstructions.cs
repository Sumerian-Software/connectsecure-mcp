using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;

namespace ConnectSecureMcp.Modules.Mcp;

internal static class McpSessionInstructions {
    private static readonly System.Text.CompositeFormat HttpUnauthenticatedFormat = System.Text.CompositeFormat.Parse(HttpUnauthenticatedTemplate);
    private static readonly System.Text.CompositeFormat DesktopUnauthenticatedFormat = System.Text.CompositeFormat.Parse(DesktopUnauthenticatedTemplate);
    private static readonly System.Text.CompositeFormat AuthenticatedFormat = System.Text.CompositeFormat.Parse(AuthenticatedTemplate);

    internal static string Build(AppConfig config, bool authenticated, McpHostMode mode, bool readOnly = false) {
        var loginUrl = ConnectSecureMcpConstants.GetLoginUrl(config);
        if (authenticated) {
            return Authenticated(config, readOnly);
        }

        return mode == McpHostMode.DesktopStdio
            ? string.Format(System.Globalization.CultureInfo.InvariantCulture, DesktopUnauthenticatedFormat, loginUrl)
            : string.Format(System.Globalization.CultureInfo.InvariantCulture, HttpUnauthenticatedFormat, loginUrl);
    }

    internal static async Task<string> BuildForHttpSessionAsync(
        HttpContext context, AppConfig config, ITokenStore tokenStore, bool readOnly, CancellationToken cancellationToken) {
        if (await IsBearerSessionValidAsync(context, tokenStore, cancellationToken).ConfigureAwait(false)) {
            return Authenticated(config, readOnly);
        }

        var authenticated = await tokenStore.HasValidTokensAsync(cancellationToken).ConfigureAwait(false);
        return Build(config, authenticated, McpHostMode.Http, readOnly);
    }

    internal static async Task<bool> IsBearerSessionValidAsync(
        HttpContext context, ITokenStore tokenStore, CancellationToken cancellationToken) {
        var authHeader = context.Request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrEmpty(authHeader) ||
            !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) {
            return false;
        }

        var token = authHeader["Bearer ".Length..];
        return await tokenStore.IsValidSessionAsync(token, cancellationToken).ConfigureAwait(false);
    }

    private static string Authenticated(AppConfig config, bool readOnly) =>
        string.Format(System.Globalization.CultureInfo.InvariantCulture, AuthenticatedFormat, config.ConnectSecure.Url)
        + (readOnly ? ReadOnlyNote : WriteNote)
        + TimeZoneNote();

    private static string TimeZoneNote() =>
        OrgTimeZone.Configured is { } zone
            ? $"\nThe organisation's time zone is {zone.Id}. ConnectSecure stores datetimes in UTC: convert users' local times to UTC."
            : "";

    private const string AuthenticatedTemplate = """
        ConnectSecure MCP session is active for {0}.
        Call cs_auth_status to confirm identity before sensitive operations.
        """;

    private const string WriteNote = """

        Every call runs as the signed-in ConnectSecure user, with that user's role permissions. Companies, assets and agents are identified by numeric ids: find them with cs_list_companies, cs_list_assets and cs_list_agents. Lists are paged with skip and limit; when more_available is true, pass next_skip. Tools that start scans, patch or restart computers, or suppress problems are in the actions toolset and act on real customer systems: confirm the exact target with the user before calling them.
        """;

    private const string ReadOnlyNote = """

        This server is read-only (CS_READ_ONLY=true): tools that change ConnectSecure refuse.
        """;

    private const string DesktopUnauthenticatedTemplate = """
        AUTHENTICATION REQUIRED — no ConnectSecure session is active.

        On this first connection you must help the user sign in before any other ConnectSecure tool:
        1. Immediately tell the user they need to sign in to ConnectSecure.
        2. Give them this login URL: {0}
        3. Ask them to open it in a browser and complete sign-in (a browser window may already have opened).
        4. After they confirm sign-in, call cs_auth_status; proceed only when authenticated=true.

        Do not call other ConnectSecure tools until authentication succeeds.
        """;

    private const string HttpUnauthenticatedTemplate = """
        AUTHENTICATION REQUIRED — authorize this MCP connection before using ConnectSecure tools.
        Your MCP client should complete OAuth using the server's protected-resource metadata.
        Browser login URL: {0}
        After connecting, call cs_auth_status to verify authenticated=true.
        """;
}
