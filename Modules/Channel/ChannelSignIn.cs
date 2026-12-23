using System.Globalization;
using System.Net;
using ModelContextProtocol.Authentication;
using ConnectSecureMcp.Modules.Mcp;
using ConnectSecureMcp.Modules.Web;

namespace ConnectSecureMcp.Modules.Channel;

/// <summary>Takes the HTTP server's existing OAuth redirect on loopback, so no inbound connectivity is needed.</summary>
internal sealed class ChannelSignIn(ChannelOptions options, IChannelSink sink, ILogger<ChannelSignIn> logger) {
    internal static readonly TimeSpan Timeout = TimeSpan.FromMinutes(10);

    private int _attempts;

    internal async Task<AuthorizationResult?> AuthorizeAsync(AuthorizationCallbackContext context, CancellationToken cancellationToken) {
        using var listener = new HttpListener();
        listener.Prefixes.Add(options.CallbackOnAllInterfaces
            ? $"http://+:{options.CallbackPort.ToString(CultureInfo.InvariantCulture)}/"
            : new Uri(options.RedirectUri, "/").AbsoluteUri);
        try {
            listener.Start();
        } catch (HttpListenerException ex) {
            throw new ChannelSourceException(
                $"can't listen on {options.RedirectUri} for the sign-in redirect; free the port or set {ChannelOptions.CallbackPortEnv}", ex);
        }

        logger.ChannelSignInNeeded(context.AuthorizationUri);
        if (Interlocked.Increment(ref _attempts) == 1 && options.OpenBrowser) {
            BrowserLauncher.TryOpen(context.AuthorizationUri.AbsoluteUri, logger);
        }
        await sink.SendAsync(SignInNotice(context.AuthorizationUri), cancellationToken).ConfigureAwait(false);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        while (true) {
            HttpListenerContext request;
            try {
                request = await listener.GetContextAsync().WaitAsync(timeout.Token).ConfigureAwait(false);
            } catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested) {
                throw new ChannelSourceException($"sign-in wasn't completed within {Timeout.TotalMinutes} minutes", ex);
            }
            if (request.Request.Url?.AbsolutePath != options.RedirectUri.AbsolutePath) {
                request.Response.StatusCode = (int)HttpStatusCode.NotFound;
                request.Response.Close();
                continue;
            }
            var query = request.Request.QueryString;
            var code = query["code"];
            // This listener stops with the sign-in, so the server shows the result page and its stylesheets.
            request.Response.Redirect(new Uri(context.AuthorizationUri,
                string.IsNullOrEmpty(code) ? ServerPages.FailedPath : ServerPages.DonePath).AbsoluteUri);
            request.Response.Close();
            if (string.IsNullOrEmpty(code)) {
                throw new ChannelSourceException("sign-in was refused or cancelled");
            }
            return new AuthorizationResult { Code = code, State = query["state"], Iss = query["iss"] };
        }
    }

    internal ChannelNotification SignInNotice(Uri authorizationUri) => new(
        $"The ConnectSecure channel must sign in to {options.ServerUrl.GetLeftPart(UriPartial.Authority)} before it can deliver events. " +
        (options.OpenBrowser ? "A browser window should have opened; if it didn't, the user can open this link: " : "The user can sign in at: ") +
        authorizationUri.AbsoluteUri,
        new Dictionary<string, string>(StringComparer.Ordinal) { ["kind"] = "status" });
}
