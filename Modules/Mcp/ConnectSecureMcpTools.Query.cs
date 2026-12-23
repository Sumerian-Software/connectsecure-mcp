using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    internal const int MaxListLimit = 500;
    internal const string AssetIdHint = "asset_id is the number in the id field of cs_list_assets, not a hostname or IP";

    private static readonly string[] Severities = ["Critical", "High", "Medium", "Low"];

    /// <summary>One list read: which rows, in which order and which page of them.</summary>
    internal sealed record ListQuery(string Path, string Area) {
        public SqlCondition Where { get; init; } = new();
        public string? OrderBy { get; init; }
        public int Limit { get; init; } = 50;
        public int Skip { get; init; }
        public IReadOnlyDictionary<string, string> Parameters { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);
        public ConnectSecureCacheTier Tier { get; init; } = ConnectSecureCacheTier.List;
    }

    internal static async Task<(List<JsonElement> Rows, int? Total)> QueryAsync(
        ConnectSecureClient client, ListQuery query, CancellationToken cancellationToken) {
        var parameters = new Dictionary<string, string>(query.Parameters, StringComparer.Ordinal) {
            ["skip"] = query.Skip.ToString(CultureInfo.InvariantCulture),
            ["limit"] = query.Limit.ToString(CultureInfo.InvariantCulture)
        };
        if (query.Where.ToString() is { Length: > 0 } condition) {
            parameters["condition"] = condition;
        }
        if (query.OrderBy is { } order) {
            parameters["order_by"] = order;
        }
        var data = await client.GetCachedAsync<JsonElement>(query.Tier, query.Path, parameters,
            [ConnectSecureCacheTags.Collection(query.Area)], cancellationToken).ConfigureAwait(false);
        var rows = Rows(data);
        return (rows, (int?)(Int(data, "total") ?? (rows.Count > 0 ? Int(rows[0], "total_count") : 0)));
    }

    private static Task<string> ListAsync(
        ConnectSecureClientFactory clientFactory, IHttpContextAccessor? httpContextAccessor, AppConfig appConfig,
        ListQuery query, string key, string[]? fields, CancellationToken cancellationToken, JsonObject? extra = null) {
        var limit = Limit(query.Limit);
        if (query.Skip < 0) {
            throw new ToolInputException("skip must be 0 or more");
        }
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var (rows, total) = await QueryAsync(client, query, cancellationToken).ConfigureAwait(false);
            return RenderRows(key, rows, fields, extra, total, skip: query.Skip, pageFull: rows.Count >= limit);
        }, cancellationToken);
    }

    /// <summary>One record by id, or a <see cref="ToolInputException"/> when ConnectSecure has none the user can see.</summary>
    internal static async Task<JsonElement> RecordAsync(
        ConnectSecureClient client, string path, string area, long id, string what, CancellationToken cancellationToken) {
        var text = id.ToString(CultureInfo.InvariantCulture);
        JsonElement data;
        try {
            data = await client.GetCachedAsync<JsonElement>(ConnectSecureCacheTier.Entity, $"{path}/{text}", null,
                [ConnectSecureCacheTags.Entity(area, id)], cancellationToken).ConfigureAwait(false);
        } catch (ConnectSecureApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound
            || ex.Message.Contains("No record found", StringComparison.OrdinalIgnoreCase)) {
            throw new ToolInputException($"ConnectSecure has no {what} {text} you can see");
        }
        var rows = Rows(data);
        return rows.Count > 0 && rows[0].ValueKind == JsonValueKind.Object && rows[0].EnumerateObject().Any()
            ? rows[0]
            : throw new ToolInputException($"ConnectSecure has no {what} {text} you can see");
    }

    /// <summary>The rows of ConnectSecure's {status, data, total} envelope.</summary>
    internal static List<JsonElement> Rows(JsonElement response) {
        var data = response.ValueKind == JsonValueKind.Object && response.TryGetProperty("data", out var inner) ? inner : response;
        return data.ValueKind switch {
            JsonValueKind.Array => [.. data.EnumerateArray()],
            JsonValueKind.Object => [data],
            _ => []
        };
    }

    internal static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string Text(long value) => value.ToString(CultureInfo.InvariantCulture);

    private static long Positive(long value, string name) =>
        value > 0 ? value : throw new ToolInputException($"{name} must be a positive integer");

    private static long? OptionalId(long? value, string name) => value is { } n ? Positive(n, name) : null;

    private static int Limit(int limit) =>
        limit is >= 1 and <= MaxListLimit ? limit : throw new ToolInputException($"limit must be 1-{MaxListLimit}");

    private static string Required(string? value, string name) => Blank(value) ?? throw new ToolInputException($"{name} is required");

    private static void RequireWritable(ApiPolicy policy) {
        if (policy.Options.ReadOnly) {
            throw new ToolInputException($"the server is read-only ({ApiPolicyOptions.ReadOnlyEnv}=true)");
        }
    }

    /// <summary>An asset id as the event inbox and proposals hold it: digits only.</summary>
    internal static string AssetId(string? raw) =>
        ParseAssetId(raw) is { } id ? Text(id) : throw new ToolInputException(AssetIdHint);

    internal static long? ParseAssetId(string? raw) =>
        long.TryParse(raw?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0 ? id : null;

    /// <summary>Severities as ConnectSecure stores them: it ignores a condition that wraps a column in a function.</summary>
    private static string[]? ParseSeverities(string? raw) {
        var names = (raw ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => Severities.FirstOrDefault(s => s.Equals(n, StringComparison.OrdinalIgnoreCase))
                ?? throw new ToolInputException($"severity must be one or more of {string.Join(", ", Severities)} (comma-separated)"))
            .Distinct(StringComparer.Ordinal).ToArray();
        return names.Length == 0 ? null : names;
    }

    internal static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long? Int(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
}
