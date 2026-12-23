using System.Net;

namespace ConnectSecureMcp.Modules.ConnectSecure.Services;

/// <summary>
/// A failed ConnectSecure call. The message carries only the operation and status code, never the
/// response body, so it is safe to show to MCP clients.
/// </summary>
internal sealed class ConnectSecureApiException : HttpRequestException {
    public ConnectSecureApiException() { }

    public ConnectSecureApiException(string message) : base(message) { }

    public ConnectSecureApiException(string message, Exception innerException) : base(message, innerException) { }

    public ConnectSecureApiException(string message, HttpStatusCode statusCode) : base(message, inner: null, statusCode) { }
}
