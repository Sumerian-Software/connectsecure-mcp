namespace ConnectSecureMcp.Modules.ConnectSecure.Services;

/// <summary>Validates raw API paths and bodies before they reach ConnectSecure, whatever the catalog or policy allows.</summary>
internal static class ApiEndpointGuard {
    internal static void ValidatePath(string? endpoint) {
        if (string.IsNullOrWhiteSpace(endpoint)) {
            throw new ToolInputException("endpoint is required");
        }

        if (!endpoint.StartsWith('/')) {
            throw new ToolInputException("endpoint must be a relative path starting with /");
        }

        if (endpoint.Contains("://", StringComparison.Ordinal)) {
            throw new ToolInputException("absolute URLs are not allowed");
        }

        if (endpoint.Contains("..", StringComparison.Ordinal)) {
            throw new ToolInputException("path traversal is not allowed");
        }

        if (endpoint.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '\\' or '#')) {
            throw new ToolInputException("endpoint must not contain whitespace, control characters, '\\' or '#'");
        }

        // .NET and ConnectSecure's web server decode the path before routing, so these would reach a route the policy never checked.
        var path = endpoint.Split('?', 2)[0];
        if (path.Contains("//", StringComparison.Ordinal)) {
            throw new ToolInputException("endpoint path must not contain '//'");
        }
        foreach (var segment in path.Split('/')) {
            var decoded = Uri.UnescapeDataString(segment);
            if (decoded is "." or ".." || (decoded != segment && decoded.IndexOfAny(['/', '\\', '%', '?', '#']) >= 0)) {
                throw new ToolInputException("endpoint path segments must not encode '/', '\\', '%', '?' or '#', or be '.' or '..'");
            }
            // The catalog matches the path as written but ConnectSecure routes the decoded one: an encoded letter
            // could match an {id} route here and reach a named route there.
            if (EncodesUnreserved(segment)) {
                throw new ToolInputException("endpoint must not percent-encode letters, digits or -._~; write them as plain text");
            }
        }
        if (new Uri("https://cs.invalid" + path).AbsolutePath.Split('/').Length != path.Split('/').Length) {
            throw new ToolInputException("endpoint path must reach ConnectSecure unchanged");
        }

        if (path.Length > 1 && path.EndsWith('/')) {
            throw new ToolInputException("ConnectSecure paths don't end with '/', e.g. /r/company/companies or /r/asset/asset_view/3");
        }
    }

    private static bool EncodesUnreserved(string segment) {
        for (var i = segment.IndexOf('%', StringComparison.Ordinal); i >= 0 && i + 2 < segment.Length; i = segment.IndexOf('%', i + 1)) {
            if (int.TryParse(segment.AsSpan(i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out var code)
                && (char.IsAsciiLetterOrDigit((char)code) || code is '-' or '.' or '_' or '~')) {
                return true;
            }
        }
        return false;
    }
}
