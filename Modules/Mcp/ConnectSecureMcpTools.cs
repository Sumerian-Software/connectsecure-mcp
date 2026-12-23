using System.Text.Json;
using System.Text.Json.Nodes;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// MCP tools. Each tool gets a <see cref="ConnectSecureClient"/> for the caller's ConnectSecure sign-in and renders
/// the trimmed, redacted result.
/// </summary>
internal partial class ConnectSecureMcpTools {
    private static readonly JsonSerializerOptions ToolJsonOptions = ConnectSecureMcpConstants.ToolJsonOptions;

    private static string ToJson(object value) => JsonSerializer.Serialize(value, ToolJsonOptions);

    private static async Task<string> WithClient(
        ConnectSecureClientFactory clientFactory, IHttpContextAccessor? httpContextAccessor, AppConfig appConfig,
        Func<ConnectSecureClient, Task<string>> run, CancellationToken cancellationToken) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client is null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        try {
            return await run(client).ConfigureAwait(false);
        } catch (UnauthorizedAccessException) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
    }

    internal static string RenderRows(
        string key, IReadOnlyList<JsonElement> rows, string[]? fields, JsonObject? extra = null, int? total = null,
        int skip = 0, bool pageFull = false) {
        var envelope = extra ?? [];
        envelope["count"] = rows.Count;
        var next = skip + rows.Count;
        if (total is { } t) {
            envelope["total"] = t;
        }
        if (rows.Count > 0 && (total is { } all ? all > next : pageFull)) {
            envelope["more_available"] = true;
            envelope["next_skip"] = next;
        }
        var array = new JsonArray([.. rows.Select(r => JsonSerializer.SerializeToNode(fields is null ? r : TrimFields(r, fields)))]);
        envelope[key] = Trimmed(array);
        return ApiOutputLimiter.Render(envelope, key);
    }

    internal static string RenderData(JsonElement data, string[]? fields = null, JsonObject? extra = null) {
        var envelope = extra ?? [];
        envelope["data"] = Trimmed(JsonSerializer.SerializeToNode(fields is null ? data : TrimFields(data, fields)));
        return ApiOutputLimiter.Render(envelope, "data");
    }

    private static JsonNode? Trimmed(JsonNode? node) {
        ApiRedactor.Redact(node);
        return node;
    }

    internal static string TrimmedJson(JsonElement payload, string[] collectionKeys, string[] fields) =>
        ToJson(TrimFields(UnwrapCollectionPayload(payload, collectionKeys), fields));

    private static HttpContext? GetContext(IHttpContextAccessor? accessor) => accessor?.HttpContext;

    internal static JsonElement TrimFields(JsonElement element, string[] allowedFields) {
        var allowed = new HashSet<string>(allowedFields, StringComparer.OrdinalIgnoreCase);
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream)) {
            WriteTrimmed(writer, element, allowed);
        }
        return JsonSerializer.Deserialize<JsonElement>(stream.ToArray());
    }

    internal static JsonElement UnwrapCollectionPayload(JsonElement payload, params string[] preferredKeys) {
        if (payload.ValueKind != JsonValueKind.Object) {
            return payload;
        }

        foreach (var key in preferredKeys) {
            if (payload.TryGetProperty(key, out var candidate) &&
                (candidate.ValueKind == JsonValueKind.Array || candidate.ValueKind == JsonValueKind.Object)) {
                return candidate;
            }
        }

        // A ConnectSecure entity response carrying an "id" (e.g. an agent with a single "custom_fields" array)
        // is already the record itself — do not unwrap its only child array as if it were a collection wrapper.
        if (payload.TryGetProperty("id", out _)) {
            return payload;
        }

        JsonElement singleCollection = default;
        var collectionCount = 0;
        foreach (var value in payload.EnumerateObject()
                     .Select(p => p.Value)
                     .Where(v => v.ValueKind is JsonValueKind.Array or JsonValueKind.Object)) {
            collectionCount++;
            singleCollection = value;
            if (collectionCount > 1) {
                break;
            }
        }

        return collectionCount == 1 ? singleCollection : payload;
    }

    private static void WriteTrimmed(Utf8JsonWriter writer, JsonElement element, HashSet<string> allowed) {
        switch (element.ValueKind) {
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray()) {
                    WriteTrimmed(writer, item, allowed);
                }
                writer.WriteEndArray();
                break;
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject().Where(p => allowed.Contains(p.Name))) {
                    prop.WriteTo(writer);
                }
                writer.WriteEndObject();
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }

    private static JsonElement? FirstObject(JsonElement result) {
        if (result.ValueKind == JsonValueKind.Array && result.GetArrayLength() > 0) {
            return result[0];
        }
        if (result.ValueKind == JsonValueKind.Object) {
            return result;
        }
        return null;
    }
}
