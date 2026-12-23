using System.Globalization;
using System.Text.Json;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;

namespace ConnectSecureMcp.Modules.ConnectSecure.Endpoints;

internal enum WebhookRecordType {
    Unknown,
    Alert,
    Asset
}

internal readonly record struct WebhookRecord(WebhookRecordType Type, long? AlertId, string? AssetId) {
    /// <summary>The cache tags this change evicts, or null when it needs tenant-wide eviction.</summary>
    internal IReadOnlyList<string>? Tags => AssetId is { } asset
        ? [ConnectSecureCacheTags.Entity(ConnectSecureCacheTags.AssetsArea, asset), ConnectSecureCacheTags.Collection(ConnectSecureCacheTags.AssetsArea),
            ConnectSecureCacheTags.Collection(ConnectSecureCacheTags.VulnerabilitiesArea)]
        : null;

    public override string ToString() => Type switch {
        WebhookRecordType.Alert => "alert" + (AlertId is { } id ? ":" + id.ToString(CultureInfo.InvariantCulture) : ""),
        WebhookRecordType.Asset => "asset" + (AssetId is { } asset ? ":" + asset : ""),
        _ => "unknown"
    };
}

/// <summary>
/// Reads which record a webhook delivery is about. ConnectSecure's API has no webhooks of its own, so deliveries come from
/// whatever relays its alerts, and the documented body (event, alert_id, asset_id, ...) is what this expects.
/// </summary>
internal static class ConnectSecureWebhookEvents {
    internal static List<WebhookRecord> Parse(byte[] body) {
        try {
            using var doc = JsonDocument.Parse(body);
            var items = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray().ToList()
                : [doc.RootElement];
            return items.Where(i => i.ValueKind == JsonValueKind.Object).Select(Read).Distinct().ToList();
        } catch (JsonException) {
            return [];
        }
    }

    internal static WebhookRecord Read(JsonElement item) {
        var alertId = item.TryGetProperty("alert_id", out var alert) ? PositiveId(alert) : null;
        var assetId = item.TryGetProperty("asset_id", out var agent) ? AssetId(agent) : null;
        var eventName = item.TryGetProperty("event", out var evt) && evt.ValueKind == JsonValueKind.String ? evt.GetString() : null;
        var isAlert = alertId is not null || eventName?.StartsWith("alert", StringComparison.OrdinalIgnoreCase) == true;
        return isAlert
            ? new WebhookRecord(WebhookRecordType.Alert, alertId, assetId)
            : assetId is not null
                ? new WebhookRecord(WebhookRecordType.Asset, null, assetId)
                : new WebhookRecord(WebhookRecordType.Unknown, null, null);
    }

    internal static string? AssetId(JsonElement value) => PositiveId(value)?.ToString(CultureInfo.InvariantCulture);

    internal static long? PositiveId(JsonElement value) => value.ValueKind switch {
        JsonValueKind.Number when value.TryGetInt64(out var n) && n > 0 => n,
        JsonValueKind.String when long.TryParse(value.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var s) && s > 0 => s,
        _ => null
    };
}
