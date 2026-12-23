using System.Net;
using System.Text.RegularExpressions;

namespace ConnectSecureMcp.Modules.ConnectSecure.SignIn;

internal enum LoginStep {
    Username,
    Password,
    Code,
    Setup,
    Unknown
}

internal sealed record LoginForm(string Action, IReadOnlyDictionary<string, string> Hidden, IReadOnlySet<string> Inputs) {
    internal LoginStep Step =>
        Action.Contains("/init", StringComparison.OrdinalIgnoreCase)
            || Action.Contains("/mfa/prompt", StringComparison.OrdinalIgnoreCase)
            || Action.Contains("/password/change", StringComparison.OrdinalIgnoreCase)
            || Inputs.Contains("passwordconfirm") || Inputs.Contains("password-confirmation") ? LoginStep.Setup
        : Inputs.Contains("loginName") ? LoginStep.Username
        : Inputs.Contains("password") ? LoginStep.Password
        : Inputs.Contains("code") ? LoginStep.Code
        : LoginStep.Unknown;
}

/// <summary>Reads the form out of one of the identity provider's server-rendered login pages.</summary>
internal static partial class LoginPageReader {
    internal static LoginForm? Read(string html) =>
        FormPattern().Matches(html)
            .Select(ReadForm)
            .OfType<LoginForm>()
            .OrderBy(f => f.Step == LoginStep.Unknown)
            .FirstOrDefault();

    internal static bool OffersExternalProvider(string html) => ExternalProviderPattern().IsMatch(html);

    private static LoginForm? ReadForm(Match form) {
        if (Attribute(form.Groups["attributes"].Value, "action") is not { Length: > 0 } action) {
            return null;
        }
        var hidden = new Dictionary<string, string>(StringComparer.Ordinal);
        var inputs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var attributes in InputPattern().Matches(form.Groups["body"].Value).Select(i => i.Groups["attributes"].Value)) {
            if (Attribute(attributes, "name") is not { Length: > 0 } name) {
                continue;
            }
            if (string.Equals(Attribute(attributes, "type"), "hidden", StringComparison.OrdinalIgnoreCase)) {
                hidden[name] = Attribute(attributes, "value") ?? "";
            } else {
                inputs.Add(name);
            }
        }
        return new LoginForm(action, hidden, inputs);
    }

    private static string? Attribute(string attributes, string name) {
        var match = AttributePattern().Matches(attributes)
            .FirstOrDefault(m => string.Equals(m.Groups["name"].Value, name, StringComparison.OrdinalIgnoreCase));
        return match is null ? null : WebUtility.HtmlDecode(match.Groups["value"].Value);
    }

    [GeneratedRegex("<form\\b(?<attributes>[^>]*)>(?<body>.*?)</form>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FormPattern();

    [GeneratedRegex("href\\s*=\\s*\"[^\"]*/login/externalidp\\?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ExternalProviderPattern();

    [GeneratedRegex("<input\\b(?<attributes>[^>]*)>", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex InputPattern();

    [GeneratedRegex("(?<name>[\\w.:-]+)\\s*=\\s*\"(?<value>[^\"]*)\"", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex AttributePattern();
}
