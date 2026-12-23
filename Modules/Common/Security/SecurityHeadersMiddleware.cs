namespace ConnectSecureMcp.Modules.Common.Security;

/// <summary>Stops the sign-in pages being framed (clickjacking) and keeps tokens out of caches.</summary>
internal sealed class SecurityHeadersMiddleware(RequestDelegate next) {
    private static readonly string[] NoStorePaths = ["/signin", "/authorize", "/token", "/register", "/login", "/callback"];

    // No form-action: browsers also apply it to the redirects after sign-in, which go to the MCP client's own callback.
    private const string ContentSecurityPolicy =
        "default-src 'none'; style-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'";

    public Task InvokeAsync(HttpContext context) {
        var headers = context.Response.Headers;
        headers.XContentTypeOptions = "nosniff";
        headers.XFrameOptions = "DENY";
        headers.ContentSecurityPolicy = ContentSecurityPolicy;
        headers["Referrer-Policy"] = "no-referrer";
        if (NoStorePaths.Any(p => context.Request.Path.StartsWithSegments(p))) {
            headers.CacheControl = "no-store";
            headers.Pragma = "no-cache";
        }
        return next(context);
    }
}
