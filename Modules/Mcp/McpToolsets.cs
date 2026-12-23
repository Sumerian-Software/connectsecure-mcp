using System.Text;

namespace ConnectSecureMcp.Modules.Mcp;

internal sealed record McpToolInfo(IReadOnlyList<string> Toolsets, bool Writes);

/// <summary>The toolset each MCP tool belongs to, and which tools a deployment exposes.</summary>
internal sealed class McpToolsets {
    internal const string ToolsetsEnv = "MCP_TOOLSETS";
    internal const string EnabledToolsEnv = "MCP_ENABLED_TOOLS";

    internal const string Core = "core";
    internal const string Api = "api";
    internal const string Companies = "companies";
    internal const string Assets = "assets";
    internal const string Vulnerabilities = "vulnerabilities";
    internal const string Compliance = "compliance";
    internal const string Reports = "reports";
    internal const string Actions = "actions";
    internal const string Events = "events";
    internal const string Triggers = "triggers";
    internal const string Proposals = "proposals";

    internal static readonly string[] Defaults = [Core, Api, Companies, Assets, Vulnerabilities, Compliance, Reports];
    internal static readonly string[] OptIn = [Actions, Events, Triggers, Proposals];
    internal static readonly string[] All = [.. Defaults, .. OptIn];

    internal static readonly IReadOnlyDictionary<string, McpToolInfo> Tools = BuildTools();

    private readonly HashSet<string> _toolsets;
    private readonly HashSet<string>? _enabledTools;

    private McpToolsets(HashSet<string> toolsets, HashSet<string>? enabledTools) {
        _toolsets = toolsets;
        _enabledTools = enabledTools;
    }

    public IReadOnlySet<string> EnabledToolsets => _toolsets;

    public bool IsAllowed(string toolName) =>
        Tools.TryGetValue(toolName, out var info)
        && info.Toolsets.Any(_toolsets.Contains)
        && (_enabledTools is null || _enabledTools.Contains(toolName));

    internal static bool IsWrite(string toolName) => Tools.TryGetValue(toolName, out var info) && info.Writes;

    /// <summary>The default toolsets; <see cref="Events"/> and <see cref="Triggers"/> join automatically when configured.
    /// <see cref="Actions"/> (scans, patches, suppressions) is only ever on when MCP_TOOLSETS names it.</summary>
    internal static string[] DefaultsFor(bool webhookReceiver, bool triggers = false) =>
        [.. Defaults,
            .. webhookReceiver ? [Events] : Array.Empty<string>(),
            .. triggers ? [Triggers] : Array.Empty<string>()];

    internal static McpToolsets FromConfiguration(IConfiguration configuration, bool webhookReceiver = false, bool triggers = false) {
        ArgumentNullException.ThrowIfNull(configuration);
        var toolsets = ParseToolsets(configuration[ToolsetsEnv], DefaultsFor(webhookReceiver, triggers));
        var enabled = ParseEnabledTools(configuration[EnabledToolsEnv], toolsets);
        return new McpToolsets(toolsets, enabled);
    }

    private static HashSet<string> ParseToolsets(string? raw, string[] defaults) {
        var names = (raw ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (names.Length == 0) {
            return [.. defaults];
        }
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in names.Select(n => n.ToLowerInvariant())) {
            switch (name) {
                case "all":
                    result.UnionWith(All);
                    break;
                case "default":
                    result.UnionWith(defaults);
                    break;
                default:
                    if (!All.Contains(name, StringComparer.Ordinal)) {
                        throw new InvalidOperationException(
                            $"Unknown toolset '{name}' in {ToolsetsEnv}. Toolsets: {string.Join(", ", All)}; " +
                            "\"default\" adds the default ones and \"all\" every one.");
                    }
                    result.Add(name);
                    break;
            }
        }
        return result;
    }

    private static HashSet<string>? ParseEnabledTools(string? raw, HashSet<string> toolsets) {
        var names = (raw ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (names.Length == 0) {
            return null;
        }
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in names.Select(NormalizeName)) {
            if (!Tools.TryGetValue(name, out var info)) {
                throw new InvalidOperationException(
                    $"{EnabledToolsEnv} names '{name}', which isn't a tool on this server. " +
                    "See the CHANGELOG for renamed and removed tools.");
            }
            if (!info.Toolsets.Any(toolsets.Contains)) {
                throw new InvalidOperationException(
                    $"{EnabledToolsEnv} names '{name}' from the {string.Join("/", info.Toolsets)} toolset, " +
                    $"which {ToolsetsEnv} doesn't enable.");
            }
            result.Add(name);
        }
        return result;
    }

    internal static string NormalizeName(string name) {
        if (name.StartsWith("cs_", StringComparison.OrdinalIgnoreCase)) {
            return name.ToLowerInvariant();
        }
        if (name.StartsWith("Cs", StringComparison.Ordinal)) {
            return ToSnakeCase(name);
        }
        return "cs_" + ToSnakeCase(name);
    }

    private static string ToSnakeCase(string name) {
        var sb = new StringBuilder(name.Length + 8);
        for (var i = 0; i < name.Length; i++) {
            var c = name[i];
            if (char.IsUpper(c) && i > 0) {
                sb.Append('_');
            }
            sb.Append(char.ToLowerInvariant(c));
        }
        return sb.ToString();
    }

    private static Dictionary<string, McpToolInfo> BuildTools() {
        var tools = new Dictionary<string, McpToolInfo>(StringComparer.Ordinal);
        void Add(string toolset, bool writes, params string[] names) {
            foreach (var name in names) {
                tools["cs_" + name] = new McpToolInfo([toolset], writes);
            }
        }

        Add(Core, false, "auth_status", "whoami", "sign_out", "clear_cache");
        Add(Api, false, "api_search", "api_describe", "api_get", "api_invoke");
        Add(Companies, false, "list_companies", "get_company", "risk_summary");
        Add(Assets, false, "list_assets", "get_asset", "list_asset_software", "list_asset_ports", "list_asset_vulnerabilities",
            "list_agents", "list_external_scans", "list_attack_surface");
        Add(Vulnerabilities, false, "list_problems", "list_problem_assets", "get_cve", "list_remediations", "list_pending_patches",
            "list_suppressions");
        Add(Compliance, false, "list_compliance_types", "get_compliance_summary", "list_compliance_assets");
        Add(Reports, false, "list_jobs", "list_event_tickets", "list_reports", "list_report_jobs", "get_report_link");
        Add(Reports, true, "create_report");
        Add(Actions, true, "scan_agent", "external_scan", "patch_assets", "suppress_problem");
        Add(Events, false, "events_list", "events_claim", "events_complete");
        Add(Triggers, false, "triggers_list");
        Add(Triggers, true, "trigger_fire");
        Add(Proposals, false, "proposal_list", "proposal_create", "proposal_reject");
        Add(Proposals, true, "proposal_approve");
        return tools;
    }
}
