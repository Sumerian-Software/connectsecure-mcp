using System.Globalization;

namespace ConnectSecureMcp.Modules.ConnectSecure.Caching;

/// <summary>Tenant-wide invalidation tags: one user's write evicts every user's cached copy.</summary>
internal static class ConnectSecureCacheTags {
    internal const string CompaniesArea = "companies";
    internal const string AgentsArea = "agents";
    internal const string AssetsArea = "assets";
    internal const string VulnerabilitiesArea = "vulnerabilities";
    internal const string ComplianceArea = "compliance";
    internal const string AttackSurfaceArea = "attack-surface";
    internal const string JobsArea = "jobs";
    internal const string ReportsArea = "reports";

    internal const string Sql = "c:sql";
    internal const string Mutable = "c:mutable";

    private const string CollectionPrefix = "c:";
    private const string EntityPrefix = "e:";
    private const string ResourcePrefix = "r:";

    private static readonly HashSet<string> NonResources = new(StringComparer.Ordinal) { "sql", "mutable" };

    private static readonly HashSet<string> WebhookResources = new(StringComparer.Ordinal) {
        Name(AssetsArea), Name(VulnerabilitiesArea)
    };

    internal static string Name(string area) => area.Trim().ToLowerInvariant();

    internal static string Collection(string area) => CollectionPrefix + Name(area);

    internal static string Entity(string area, string id) => EntityPrefix + Name(area) + ":" + CanonicalId(id);

    internal static string Entity(string area, long id) => Entity(area, id.ToString(CultureInfo.InvariantCulture));

    /// <summary>Carried by every entry tagged with the area's collection or entity tags, so it evicts all of them.</summary>
    internal static string Resource(string area) => ResourcePrefix + Name(area);

    internal static string Identity(string sessionId) => "i:" + sessionId;

    internal static string CanonicalId(string id) {
        var trimmed = id.Trim();
        return long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n)
            ? n.ToString(CultureInfo.InvariantCulture)
            : trimmed;
    }

    /// <summary>The resource a <c>c:</c>, <c>e:</c> or <c>r:</c> tag belongs to, or null for any other tag.</summary>
    internal static string? ResourceOf(string tag) {
        string rest;
        if (tag.StartsWith(EntityPrefix, StringComparison.Ordinal)) {
            var separator = tag.IndexOf(':', EntityPrefix.Length);
            rest = separator < 0 ? "" : tag[EntityPrefix.Length..separator];
        } else if (tag.StartsWith(CollectionPrefix, StringComparison.Ordinal) || tag.StartsWith(ResourcePrefix, StringComparison.Ordinal)) {
            rest = tag[2..];
        } else {
            return null;
        }
        return rest.Length == 0 || NonResources.Contains(rest) ? null : rest;
    }

    /// <summary>True when every tag names a record type that webhook deliveries report changes to.</summary>
    internal static bool IsWebhookCovered(IReadOnlyCollection<string> tags) =>
        tags.Count > 0 && tags.All(t => ResourceOf(t) is { } resource && WebhookResources.Contains(resource));
}
