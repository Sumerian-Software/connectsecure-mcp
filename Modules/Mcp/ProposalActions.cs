using System.Text.Json;
using System.Text.Json.Nodes;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// The typed writes a proposal can hold, and how each one's arguments become a <see cref="WritePlan"/>. Creating and approving a
/// proposal both go through here, so stored arguments are validated again when someone approves.
/// </summary>
internal static class ProposalActions {
    private sealed record Spec(string[] Arguments, Func<Args, WritePlan> Plan);

    private static readonly Dictionary<string, Spec> Specs = new(StringComparer.Ordinal) {
        ["cs_scan_agent"] = new(["agent_id", "company_id", "scan_type"], a =>
            ConnectSecureMcpTools.ScanAgentPlan(a.Int("agent_id") ?? 0, a.Int("company_id") ?? 0, a.Str("scan_type"))),
        ["cs_external_scan"] = new(["company_id", "discovery_settings"], a =>
            ConnectSecureMcpTools.ExternalScanPlan(a.Int("company_id") ?? 0, a.Ints("discovery_settings"))),
        ["cs_patch_assets"] = new(["company_id", "asset_ids", "product", "patch_type", "trigger_reboot"], a =>
            ConnectSecureMcpTools.PatchAssetsPlan(a.Int("company_id") ?? 0, a.Ints("asset_ids"), a.Str("product"), a.OptStr("patch_type"),
                a.Bool("trigger_reboot") ?? false)),
        ["cs_suppress_problem"] = new(["asset_id", "problem_id", "reason", "until", "approver"], a =>
            ConnectSecureMcpTools.SuppressProblemPlan(a.Int("asset_id") ?? 0, a.Int("problem_id") ?? 0, a.Str("reason"), a.Str("until"), a.Str("approver"))),
        ["cs_create_report"] = new(["company_id", "report_id"], a =>
            ConnectSecureMcpTools.CreateReportPlan(a.Int("company_id") ?? 0, a.Str("report_id")))
    };

    internal static IReadOnlyCollection<string> Tools => Specs.Keys;

    /// <summary>Validates <paramref name="arguments"/> for <paramref name="tool"/>; returns the plan and the canonical arguments.</summary>
    internal static (WritePlan Plan, string Canonical) Build(string tool, JsonElement arguments) {
        var name = McpToolsets.NormalizeName(tool?.Trim() ?? "");
        if (!Specs.TryGetValue(name, out var spec)) {
            throw new ToolInputException($"tool must be one of {string.Join(", ", Specs.Keys)}");
        }
        if (arguments.ValueKind != JsonValueKind.Object) {
            throw new ToolInputException("arguments must be an object with the tool's arguments");
        }
        var unknown = arguments.EnumerateObject().Select(p => p.Name).Where(n => !spec.Arguments.Contains(n, StringComparer.Ordinal)).ToList();
        if (unknown.Count > 0) {
            throw new ToolInputException($"{name} doesn't take {string.Join(", ", unknown)}; its arguments are {string.Join(", ", spec.Arguments)}");
        }
        var canonical = new JsonObject();
        foreach (var argument in spec.Arguments) {
            if (arguments.TryGetProperty(argument, out var value) && value.ValueKind != JsonValueKind.Null) {
                canonical[argument] = JsonNode.Parse(value.GetRawText());
            }
        }
        return (spec.Plan(new Args(name, arguments)), canonical.ToJsonString());
    }

    /// <summary>Rebuilds the plan from stored canonical arguments.</summary>
    internal static WritePlan Rebuild(string tool, string canonical) =>
        Build(tool, JsonElement.Parse(canonical)).Plan;

    private sealed class Args(string tool, JsonElement values) {
        private JsonElement? Get(string name) =>
            values.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null ? v : null;

        private ToolInputException Wrong(string name, string kind) => new($"{tool}: arguments.{name} must be {kind}");

        public string Str(string name) => OptStr(name) ?? throw new ToolInputException($"{tool}: arguments.{name} is required");

        public string? OptStr(string name) => Get(name) switch {
            null => null,
            { ValueKind: JsonValueKind.String } v => v.GetString(),
            _ => throw Wrong(name, "a string")
        };

        public long? Int(string name) => Get(name) switch {
            null => null,
            { ValueKind: JsonValueKind.Number } v when v.TryGetInt64(out var n) => n,
            _ => throw Wrong(name, "an integer")
        };

        public bool? Bool(string name) => Get(name) switch {
            null => null,
            { ValueKind: JsonValueKind.True } => true,
            { ValueKind: JsonValueKind.False } => false,
            _ => throw Wrong(name, "true or false")
        };

        public long[] Ints(string name) => Get(name) switch {
            { ValueKind: JsonValueKind.Array } v when v.EnumerateArray().All(i => i.ValueKind == JsonValueKind.Number && i.TryGetInt64(out _)) =>
                [.. v.EnumerateArray().Select(i => i.GetInt64())],
            _ => throw Wrong(name, "an array of integers")
        };
    }
}
