using System.Text.Json;
using System.Text.RegularExpressions;
using ConnectSecureMcp.Modules.Mcp;
using ConnectSecureMcp.Modules.ConnectSecure.Events;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.Triggers;

namespace ConnectSecureMcp.Modules.AlertWorker;

internal sealed record AlertWorkerRule {
    public required string Name { get; init; }
    public bool Enabled { get; init; } = true;
    public required IReadOnlySet<string> Events { get; init; }
    public TriggerConditions Conditions { get; init; } = new();
    public required string Prompt { get; init; }
    public required IReadOnlyList<string> ReadTools { get; init; }
    public IReadOnlyList<string> ProposeTools { get; init; } = [];
    public bool CompleteEvent { get; init; }
    public string? Model { get; init; }
    public int? MaxTokens { get; init; }
    public int? TimeoutSeconds { get; init; }

    internal bool Matches(InboxDelivery delivery) =>
        Enabled && delivery.Event is { } e && Events.Contains(e) && Conditions.Matches(delivery);
}

internal static partial class AlertWorkerRules {
    internal const int MaxRules = 50;
    internal const int MaxPromptChars = 8_000;

    internal static readonly string[] DefaultReadTools = [
        "cs_get_asset", "cs_list_asset_vulnerabilities", "cs_list_asset_software", "cs_list_asset_ports", "cs_list_problems",
        "cs_list_problem_assets", "cs_get_cve", "cs_list_remediations", "cs_list_suppressions", "cs_list_event_tickets", "cs_list_jobs"
    ];

    // Not the worker's business: raw writes, its own session, the inbox, triggers and other proposals.
    private static readonly HashSet<string> NotForTheWorker = new(StringComparer.Ordinal) {
        "cs_auth_status", "cs_whoami", "cs_sign_out", "cs_clear_cache", "cs_events_list", "cs_events_claim",
        "cs_events_complete", "cs_triggers_list", "cs_proposal_list", "cs_proposal_create", "cs_proposal_reject",
        ApiRawAccess.InvokeTool
    };

    private static readonly string[] Fields =
        ["name", "enabled", "events", "conditions", "prompt", "read_tools", "propose_tools", "complete_event", "model", "max_tokens", "timeout_seconds"];

    internal static IReadOnlySet<string> AllowedReadTools { get; } = McpToolsets.Tools
        .Where(t => !t.Value.Writes && !NotForTheWorker.Contains(t.Key))
        .Select(t => t.Key)
        .ToHashSet(StringComparer.Ordinal);

    internal static (List<AlertWorkerRule> Rules, List<string> Errors) Parse(string json) {
        var errors = new List<string>();
        var rules = new List<AlertWorkerRule>();
        JsonDocument doc;
        try {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        } catch (JsonException ex) {
            return (rules, [$"not valid JSON: {ex.Message}"]);
        }
        using (doc) {
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("rules", out var list) || list.ValueKind != JsonValueKind.Array) {
                return (rules, ["expected an object with a \"rules\" array"]);
            }
            if (list.GetArrayLength() > MaxRules) {
                errors.Add($"at most {MaxRules} rules");
            }
            var index = 0;
            foreach (var item in list.EnumerateArray()) {
                var where = $"rules[{index++}]";
                if (ParseRule(item, where, errors) is { } rule) {
                    if (rules.Any(r => r.Name == rule.Name)) {
                        errors.Add($"{where}: duplicate name '{rule.Name}'");
                    }
                    rules.Add(rule);
                }
            }
        }
        if (errors.Count == 0 && !rules.Any(r => r.Enabled)) {
            errors.Add("no enabled rules: the worker would never run");
        }
        return (rules, errors);
    }

    private static AlertWorkerRule? ParseRule(JsonElement item, string where, List<string> errors) {
        if (item.ValueKind != JsonValueKind.Object) {
            errors.Add($"{where}: must be an object");
            return null;
        }
        errors.AddRange(item.EnumerateObject().Where(p => !Fields.Contains(p.Name, StringComparer.Ordinal))
            .Select(p => $"{where}: unknown field '{p.Name}'; fields are {string.Join(", ", Fields)}"));
        var name = Text(item, "name");
        if (name is null || !NamePattern().IsMatch(name)) {
            errors.Add($"{where}: name is required: 1-64 lowercase letters, digits, '-' or '_'");
        }
        var prompt = Text(item, "prompt");
        if (string.IsNullOrWhiteSpace(prompt) || prompt.Length > MaxPromptChars) {
            errors.Add($"{where}: prompt is required, at most {MaxPromptChars} characters: what to investigate and what a good outcome is");
        }
        var events = Strings(item, "events", where, errors) ?? ["alert.failure"];
        foreach (var unknown in events.Where(e => !EventInboxDeliveries.KnownEvents.Contains(e, StringComparer.Ordinal))) {
            errors.Add($"{where}: unknown event '{unknown}'; events are {string.Join(", ", EventInboxDeliveries.KnownEvents)}");
        }
        var readTools = Strings(item, "read_tools", where, errors) ?? DefaultReadTools;
        foreach (var tool in readTools.Where(t => !AllowedReadTools.Contains(t))) {
            errors.Add($"{where}: '{tool}' can't be a read tool: only read-only ConnectSecure tools, not session, inbox, trigger or proposal tools");
        }
        var proposeTools = Strings(item, "propose_tools", where, errors) ?? [];
        foreach (var tool in proposeTools.Where(t => !ProposalActions.Tools.Contains(t))) {
            errors.Add($"{where}: '{tool}' can't be proposed; propose_tools are {string.Join(", ", ProposalActions.Tools)}");
        }
        int? Int(string field, int min, int max) {
            if (!item.TryGetProperty(field, out var v)) {
                return null;
            }
            if (v.TryGetInt32(out var n) && n >= min && n <= max) {
                return n;
            }
            errors.Add($"{where}: {field} must be an integer from {min} to {max}");
            return null;
        }
        bool Flag(string field, bool fallback) {
            if (!item.TryGetProperty(field, out var v)) {
                return fallback;
            }
            if (v.ValueKind is JsonValueKind.True or JsonValueKind.False) {
                return v.GetBoolean();
            }
            errors.Add($"{where}: {field} must be true or false");
            return fallback;
        }
        return new AlertWorkerRule {
            Name = name ?? "",
            Enabled = Flag("enabled", true),
            Events = events.ToHashSet(StringComparer.Ordinal),
            Conditions = TriggerOptions.ParseConditions(item, where, errors),
            Prompt = prompt ?? "",
            ReadTools = [.. readTools.Distinct(StringComparer.Ordinal)],
            ProposeTools = [.. proposeTools.Distinct(StringComparer.Ordinal)],
            CompleteEvent = Flag("complete_event", false),
            Model = Text(item, "model"),
            MaxTokens = Int("max_tokens", 1_000, 2_000_000),
            TimeoutSeconds = Int("timeout_seconds", 10, 900)
        };
    }

    private static string? Text(JsonElement item, string field) =>
        item.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && s.Trim().Length > 0 ? s.Trim() : null;

    private static string[]? Strings(JsonElement item, string field, string where, List<string> errors) {
        if (!item.TryGetProperty(field, out var v)) {
            return null;
        }
        if (v.ValueKind == JsonValueKind.Array && v.EnumerateArray().All(e => e.ValueKind == JsonValueKind.String)) {
            var values = v.EnumerateArray().Select(e => e.GetString()!.Trim());
            return [.. field.EndsWith("_tools", StringComparison.Ordinal) ? values.Select(McpToolsets.NormalizeName) : values];
        }
        errors.Add($"{where}: {field} must be an array of strings");
        return null;
    }

    [GeneratedRegex("^[a-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();
}
