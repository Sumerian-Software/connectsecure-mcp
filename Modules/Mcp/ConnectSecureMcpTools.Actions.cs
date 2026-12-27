using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// Tools that act on customers' networks and endpoints. Without confirm=true each returns a preview naming the target;
/// clients that support elicitation are asked directly.
/// </summary>
internal sealed partial class ConnectSecureMcpTools {
    private const string ConfirmHint = "Nothing ran. Show this to the user; if they approve, call again with the same arguments, " +
                                       "confirm=true and this confirmation_token. It works once, for this exact action, within 5 minutes.";

    private const int MaxPatchAssets = 100;

    // The values the portal's scan dialog offers; the API documentation doesn't list them.
    private static readonly string[] ScanTypes = ["FULLSCAN", "ADSCAN", "NETWORKSCAN", "COMPLIANCE"];

    private static string TokenProblem(ApiConfirmationResult result) => result switch {
        ApiConfirmationResult.Expired => "That confirmation_token expired.",
        ApiConfirmationResult.Replayed => "That confirmation_token was already used.",
        ApiConfirmationResult.Mismatch => "That confirmation_token is for a different action or arguments.",
        _ => "That confirmation_token isn't valid.",
    };

    [McpServerTool(ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Start a scan with a ConnectSecure agent. The client asks the user to approve, then it runs; a client that can't ask gets a preview and a confirmation_token instead. " +
                 "Follow it with cs_list_agents: last_scanned_time moves when the scan finishes. cs_list_jobs shows probe scans and failures.")]
    public static Task<string> CsScanAgent(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("Agent id from cs_list_agents")] long agent_id,
        [Description("The agent's company_id")] long company_id,
        [Description("FULLSCAN, ADSCAN (Active Directory), NETWORKSCAN or COMPLIANCE")] string scan_type,
        [Description("Only after a preview: true, with its confirmation_token, to do it")] bool confirm = false,
        [Description("With confirm=true: the confirmation_token from this action's preview")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        ApiConfirmationTokens? tokens = null,
        CancellationToken cancellationToken = default) =>
        RunActionAsync(clientFactory, httpContextAccessor, appConfig, policy, context, tokens, confirm, confirmation_token,
            ScanAgentPlan(agent_id, company_id, scan_type), cancellationToken);

    internal static WritePlan ScanAgentPlan(long agent_id, long company_id, string scan_type) {
        var (agent, company) = (Positive(agent_id, "agent_id"), Positive(company_id, "company_id"));
        var type = Required(scan_type, "scan_type").ToUpperInvariant();
        if (!ScanTypes.Contains(type, StringComparer.Ordinal)) {
            throw new ToolInputException($"scan_type must be one of {string.Join(", ", ScanTypes)}");
        }
        return new WritePlan("POST", "/w/company/scan", null, $"start a {type} scan with agent {Text(agent)} of company {Text(company)}") {
            Body = new { data = new { agent_id = agent, company_id = company, scan_type = type } },
            Agent = (agent, company),
            CacheArea = ConnectSecureCacheTags.JobsArea
        };
    }

    [McpServerTool(ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Start an external (internet-facing) scan of a company's configured targets. The client asks the user to approve, then it runs; a client that can't ask gets a preview and a confirmation_token instead. " +
                 "Find the target ids with cs_api_get on /r/company/discovery_settings.")]
    public static Task<string> CsExternalScan(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("Company id")] long company_id,
        [Description("Ids of the company's external discovery settings to scan")] long[] discovery_settings,
        [Description("Only after a preview: true, with its confirmation_token, to do it")] bool confirm = false,
        [Description("With confirm=true: the confirmation_token from this action's preview")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        ApiConfirmationTokens? tokens = null,
        CancellationToken cancellationToken = default) =>
        RunActionAsync(clientFactory, httpContextAccessor, appConfig, policy, context, tokens, confirm, confirmation_token,
            ExternalScanPlan(company_id, discovery_settings), cancellationToken);

    internal static WritePlan ExternalScanPlan(long company_id, long[] discovery_settings) {
        var company = Positive(company_id, "company_id");
        var targets = Ids(discovery_settings, "discovery_settings", MaxPatchAssets);
        return new WritePlan("POST", "/w/company/external_scan", null,
            $"start an external scan of targets {string.Join(", ", targets.Select(Text))} of company {Text(company)}") {
            Body = new { company_id = company, discovery_settings = targets },
            CacheArea = ConnectSecureCacheTags.JobsArea
        };
    }

    [McpServerTool(ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = true)]
    [Description("Patch an application or the operating system on specific assets now. It changes live computers, and with trigger_reboot=true restarts them. " +
                 "The client asks the user to approve, then it runs; a client that can't ask gets a preview and a confirmation_token instead. Confirm the assets and product with the user first. When cs_list_remediations gives the product's remediation_action as Uninstall, this may remove it.")]
    public static Task<string> CsPatchAssets(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("The assets' company_id; one company per call")] long company_id,
        [Description("Asset ids to patch (at most 100)")] long[] asset_ids,
        [Description("Product to patch, exactly as cs_list_remediations gives it, e.g. 7-Zip, or the OS name for patch_type=os")] string product,
        [Description("application (default) or os")] string patch_type = "application",
        [Description("Restart the computers after patching")] bool trigger_reboot = false,
        [Description("Only after a preview: true, with its confirmation_token, to do it")] bool confirm = false,
        [Description("With confirm=true: the confirmation_token from this action's preview")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        ApiConfirmationTokens? tokens = null,
        CancellationToken cancellationToken = default) =>
        RunActionAsync(clientFactory, httpContextAccessor, appConfig, policy, context, tokens, confirm, confirmation_token,
            PatchAssetsPlan(company_id, asset_ids, product, patch_type, trigger_reboot), cancellationToken);

    internal static WritePlan PatchAssetsPlan(long company_id, long[] asset_ids, string product, string? patch_type, bool trigger_reboot) {
        var company = Positive(company_id, "company_id");
        var assets = Ids(asset_ids, "asset_ids", MaxPatchAssets);
        var name = Required(product, "product");
        var type = Blank(patch_type)?.ToLowerInvariant() ?? "application";
        if (type is not ("application" or "os")) {
            throw new ToolInputException("patch_type must be application or os");
        }
        var body = new Dictionary<string, object>(StringComparer.Ordinal) {
            ["companies"] = new[] { company },
            ["assets"] = assets,
            ["included_application"] = new[] { name },
            ["patch_type"] = type,
            ["trigger_reboot"] = trigger_reboot,
            ["patch_when"] = "now"
        };
        if (type == "application") {
            body["type"] = "application";
        }
        return new WritePlan("POST", "/w/company/patch_now", assets.Length == 1 ? Text(assets[0]) : null,
            $"patch {name} ({type}) now on asset{(assets.Length == 1 ? "" : "s")} {string.Join(", ", assets.Select(Text))} of company {Text(company)}"
                + (trigger_reboot ? " and restart them" : " without restarting them")) {
            Body = body,
            ApplicationPatch = type == "application" ? (name, company) : null,
            CacheArea = ConnectSecureCacheTags.JobsArea
        };
    }

    [McpServerTool(ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = true)]
    [Description("Ask to suppress a problem (accept the risk) on one asset until a date. It creates an open request that the approver decides on in ConnectSecure. " +
                 "The client asks the user to approve, then it runs; a client that can't ask gets a preview and a confirmation_token instead.")]
    public static Task<string> CsSuppressProblem(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("Asset id")] long asset_id,
        [Description("problem_id from cs_list_asset_vulnerabilities for that asset")] long problem_id,
        [Description("Why the risk is accepted")] string reason,
        [Description("Last day of the suppression, YYYY-MM-DD")] string until,
        [Description("Email of the ConnectSecure user who approves it")] string approver,
        [Description("Only after a preview: true, with its confirmation_token, to do it")] bool confirm = false,
        [Description("With confirm=true: the confirmation_token from this action's preview")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        ApiConfirmationTokens? tokens = null,
        CancellationToken cancellationToken = default) =>
        RunActionAsync(clientFactory, httpContextAccessor, appConfig, policy, context, tokens, confirm, confirmation_token,
            SuppressProblemPlan(asset_id, problem_id, reason, until, approver), cancellationToken);

    internal static WritePlan SuppressProblemPlan(long asset_id, long problem_id, string reason, string until, string approver) {
        var (asset, problem) = (Positive(asset_id, "asset_id"), Positive(problem_id, "problem_id"));
        var (why, by) = (Required(reason, "reason"), Required(approver, "approver"));
        if (!by.Contains('@', StringComparison.Ordinal)) {
            throw new ToolInputException("approver must be the email of a ConnectSecure user");
        }
        if (!DateOnly.TryParseExact(Required(until, "until"), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)) {
            throw new ToolInputException("until must be YYYY-MM-DD");
        }
        return new WritePlan("POST", "/w/asset/suppress_vulnerability", Text(asset),
            $"ask {by} to approve suppressing problem {Text(problem)} on asset {Text(asset)} until {end:yyyy-MM-dd}, because: {why}") {
            CacheArea = ConnectSecureCacheTags.VulnerabilitiesArea,
            PrepareBody = async (client, ct) => {
                var record = await RecordAsync(client, "/r/asset/asset_view", ConnectSecureCacheTags.AssetsArea, asset, "asset", ct).ConfigureAwait(false);
                var (found, _) = await QueryAsync(client, new ListQuery("/r/report_queries/asset_wise_vulnerabilities", ConnectSecureCacheTags.AssetsArea) {
                    Where = new SqlCondition().Equal("asset_id", asset).Equal("problem_id", problem),
                    Limit = 1
                }, ct).ConfigureAwait(false);
                if (found is not [var row, ..]) {
                    throw new ToolInputException($"asset {Text(asset)} has no open problem {Text(problem)}");
                }
                return new {
                    data = new {
                        problem_id = problem,
                        problem_name = Str(row, "problem_name"),
                        company_id = Int(record, "company_id"),
                        company_name = Str(record, "company_name"),
                        asset_id = asset,
                        asset_name = Blank(Str(record, "host_name")) ?? Str(record, "ip"),
                        reason = why,
                        internal_users = new[] { by },
                        suppression_status = "Open",
                        suppressed_till = end.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + "T23:59:59"
                    }
                };
            }
        };
    }

    // The portal's own call for deciding on suppressions; the API documentation doesn't list it.
    private const string SuppressionDecisionPath = "/w/exception/suppress_vulnerability/updateexception";

    private const int MaxSuppressionComment = 250;
    private const int SuppressionReadBacks = 5;

    [McpServerTool(ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = true)]
    [Description("Reject an open suppression request, or end an approved suppression so the problem counts as a risk again. It can't approve one: a person does that in ConnectSecure. " +
                 "The client asks the user to approve, then it runs; a client that can't ask gets a preview and a confirmation_token instead.")]
    public static Task<string> CsCloseSuppression(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("Suppression id from cs_list_suppressions")] long suppression_id,
        [Description("reject (an Open request) or end (an Approved suppression)")] string decision,
        [Description("Why, up to 250 characters; ConnectSecure keeps it with the record")] string comment,
        [Description("Only after a preview: true, with its confirmation_token, to do it")] bool confirm = false,
        [Description("With confirm=true: the confirmation_token from this action's preview")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        ApiConfirmationTokens? tokens = null,
        CancellationToken cancellationToken = default) =>
        RunActionAsync(clientFactory, httpContextAccessor, appConfig, policy, context, tokens, confirm, confirmation_token,
            CloseSuppressionPlan(suppression_id, decision, comment), cancellationToken);

    internal static WritePlan CloseSuppressionPlan(long suppression_id, string decision, string comment) {
        var id = Positive(suppression_id, "suppression_id");
        var why = Required(comment, "comment");
        if (why.Length > MaxSuppressionComment) {
            throw new ToolInputException($"comment must be at most {Text(MaxSuppressionComment)} characters");
        }
        var reject = Required(decision, "decision").ToLowerInvariant() switch {
            "reject" => true,
            "end" => false,
            _ => throw new ToolInputException("decision must be reject or end")
        };
        var (from, to) = reject ? ("Open", "Rejected") : ("Approved", "Unsuppressed");
        return new WritePlan("POST", SuppressionDecisionPath, null,
            $"{(reject ? "reject suppression request" : "end suppression")} {Text(id)}, because: {why}") {
            Body = reject
                ? new { id = new[] { id }, suppression_status = to, approver_comments = why }
                : new { id = new[] { id }, suppression_status = to, unsuppress_comments = why },
            CacheArea = ConnectSecureCacheTags.VulnerabilitiesArea,
            DescribeTarget = async (client, ct) => {
                var record = await SuppressionAsync(client, id, ct).ConfigureAwait(false);
                var status = Str(record, "suppression_status");
                return string.Equals(status, from, StringComparison.OrdinalIgnoreCase)
                    ? $" ({Str(record, "problem_name")} on {Blank(Str(record, "asset_name")) ?? "every asset it covers"}, {Str(record, "company_name")})"
                    : throw new ToolInputException($"suppression {Text(id)} is {status ?? "in an unknown state"}; {(reject ? "only an Open request can be rejected" : "only an Approved one can be ended")}");
            },
            ReadBack = async (client, ct) => {
                // ConnectSecure can return the old status for a moment after it accepts the change.
                for (var attempt = 1; ; attempt++) {
                    var status = Str(await SuppressionAsync(client, id, ct).ConfigureAwait(false), "suppression_status");
                    var changed = string.Equals(status, to, StringComparison.OrdinalIgnoreCase);
                    if (changed || attempt == SuppressionReadBacks) {
                        return new System.Text.Json.Nodes.JsonObject {
                            ["suppression_status"] = status,
                            ["changed"] = changed,
                            ["note"] = changed ? null : "ConnectSecure accepted the change but still shows the old status. Check cs_list_suppressions before trying again."
                        };
                    }
                    await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
                }
            }
        };
    }

    private static async Task<JsonElement> SuppressionAsync(ConnectSecureClient client, long id, CancellationToken cancellationToken) {
        // Read live: a cached status could let a decision through on a request someone else already closed.
        var data = await client.GetAsync<JsonElement>("/r/asset/suppress_vulnerability", new Dictionary<string, string>(StringComparer.Ordinal) {
            ["condition"] = new SqlCondition().Equal("id", id).ToString(),
            ["skip"] = "0",
            ["limit"] = "1"
        }, cancellationToken).ConfigureAwait(false);
        return Rows(data) is [var record, ..] && Int(record, "id") == id
            ? record
            : throw new ToolInputException($"ConnectSecure has no suppression {Text(id)} you can see");
    }

    private static long[] Ids(long[]? ids, string name, int max) {
        var distinct = (ids ?? []).Distinct().ToArray();
        return distinct.Length is 0 ? throw new ToolInputException($"{name} is required")
            : distinct.Length > max ? throw new ToolInputException($"{name} takes at most {Text(max)} ids")
            : distinct.All(i => i > 0) ? distinct
            : throw new ToolInputException($"{name} must be positive integers");
    }

    /// <summary>Asks the user, and accepts an approval carried back by the client only for the request it was given for.</summary>
    private static async Task<ElicitationOutcome> AskAsync(
        RequestContext<CallToolRequestParams>? context, ApiConfirmationTokens? tokens, ApiConfirmationBinding binding, string message,
        CancellationToken cancellationToken) {
        if (tokens is null) {
            return McpInteractions.CanAsk(context?.Server) ? ElicitationOutcome.Failed : ElicitationOutcome.Unsupported;
        }
        var outcome = await McpInteractions.TryConfirmAsync(context, message, () => tokens.Issue(binding).Token, cancellationToken).ConfigureAwait(false);
        if (outcome == ElicitationOutcome.Confirmed && McpInteractions.ApprovalToken(context) is { } approval
            && await tokens.RedeemAsync(approval, binding, cancellationToken).ConfigureAwait(false) is not ApiConfirmationResult.Valid and var refused) {
            throw new ToolInputException($"{TokenProblem(refused)} Nothing ran; call again to ask the user once more.");
        }
        return outcome;
    }

    private static Task<string> RunActionAsync(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        RequestContext<CallToolRequestParams>? context,
        ApiConfirmationTokens? tokens,
        bool confirm,
        string? confirmationToken,
        WritePlan plan,
        CancellationToken cancellationToken) {
        if (policy.OperatorDenial(plan.Method, plan.Path) is { } denial) {
            throw new ToolInputException($"not allowed: {denial}");
        }
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var target = await DescribeTargetAsync(client, plan, cancellationToken).ConfigureAwait(false);

            var body = plan.PrepareBody is { } prepare ? await prepare(client, cancellationToken).ConfigureAwait(false) : plan.Body;

            // Ask the user whenever the client can, so confirm=true from the model never approves an action on its own.
            var binding = ApiConfirmationBinding.For(plan.Method, plan.Path, JsonSerializer.SerializeToNode(body), client.SessionId);
            var outcome = await AskAsync(context, tokens, binding, $"ConnectSecure: {target}?", cancellationToken).ConfigureAwait(false);
            var tokenRun = outcome == ElicitationOutcome.Unsupported && !policy.Options.RequireHumanConfirmation && tokens is not null;
            var redeemed = tokenRun && confirm && confirmationToken is { Length: > 0 }
                ? await tokens!.RedeemAsync(confirmationToken, binding, cancellationToken).ConfigureAwait(false)
                : (ApiConfirmationResult?)null;
            if (outcome != ElicitationOutcome.Confirmed && redeemed != ApiConfirmationResult.Valid) {
                // A token is only handed out with a preview, so confirm=true alone can't skip showing the action.
                var issued = tokenRun ? tokens!.Issue(binding) : default;
                return ToJson(new {
                    dry_run = true,
                    action = target,
                    request = $"{plan.Method} {plan.Path}",
                    body,
                    confirmation_token = tokenRun ? issued.Token : null,
                    expires_at = tokenRun ? issued.ExpiresAt.ToString("O", CultureInfo.InvariantCulture) : null,
                    next_step = outcome == ElicitationOutcome.Declined ? "The user declined. Nothing ran."
                        : outcome == ElicitationOutcome.Failed ? PromptFailed
                        : policy.Options.RequireHumanConfirmation || tokens is null ? NoHumanConfirmation
                        : redeemed is { } failed ? $"{TokenProblem(failed)} {ConfirmHint}"
                        : ConfirmHint
                });
            }
            return await ExecutePlanAsync(client, plan, target, cancellationToken).ConfigureAwait(false);
        }, cancellationToken);
    }

    /// <summary>The plan's summary with the asset's hostname, so a person can recognise the target.</summary>
    internal static async Task<string> DescribeTargetAsync(ConnectSecureClient client, WritePlan plan, CancellationToken cancellationToken) {
        if (plan.DescribeTarget is { } describe) {
            return plan.Summary + await describe(client, cancellationToken).ConfigureAwait(false);
        }
        if (plan.Agent is { } scanner) {
            var (found, _) = await QueryAsync(client, new ListQuery("/r/company/agents", ConnectSecureCacheTags.AgentsArea) {
                Where = new SqlCondition().Equal("id", scanner.Id).Equal("company_id", scanner.CompanyId),
                Limit = 1
            }, cancellationToken).ConfigureAwait(false);
            return found is [var agent, ..]
                ? $"{plan.Summary} ({Blank(Str(agent, "host_name")) ?? Str(agent, "ip")})"
                : throw new ToolInputException($"company {Text(scanner.CompanyId)} has no agent {Text(scanner.Id)} you can see");
        }
        if (ParseAssetId(plan.AssetId) is not { } id) {
            return plan.Summary + await UninstallWarningAsync(client, plan, cancellationToken).ConfigureAwait(false);
        }
        var asset = await RecordAsync(client, "/r/asset/asset_view", ConnectSecureCacheTags.AssetsArea, id, "asset", cancellationToken).ConfigureAwait(false);
        var host = Blank(Str(asset, "host_name")) ?? Blank(Str(asset, "ip"));
        return plan.Summary + (host is null ? "" : $" ({host})")
            + await UninstallWarningAsync(client, plan, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<string> UninstallWarningAsync(ConnectSecureClient client, WritePlan plan, CancellationToken cancellationToken) {
        if (plan.ApplicationPatch is not { } patch) {
            return "";
        }
        var fixes = await RemediationPlanAsync(client, patch.CompanyId, cancellationToken).ConfigureAwait(false);
        return fixes.Any(f => string.Equals(Str(f, "product"), patch.Product, StringComparison.OrdinalIgnoreCase)
                && Str(f, "remediation_action")?.Contains("uninstall", StringComparison.OrdinalIgnoreCase) == true)
            ? $". Warning: ConnectSecure lists the fix for {patch.Product} as Uninstall, so this may remove it"
            : "";
    }

    /// <summary>Runs an approved plan. Callers must have checked policy and obtained the user's approval.</summary>
    internal static async Task<string> ExecutePlanAsync(ConnectSecureClient client, WritePlan plan, string target, CancellationToken cancellationToken) {
        var body = plan.PrepareBody is { } prepare ? await prepare(client, cancellationToken).ConfigureAwait(false) : plan.Body;
        var result = await client.PostAsync<JsonElement>(plan.Path, body, cancellationToken: cancellationToken).ConfigureAwait(false);
        await client.InvalidateCacheAsync([ConnectSecureCacheTags.Resource(plan.CacheArea)], cancellationToken).ConfigureAwait(false);
        var extra = new System.Text.Json.Nodes.JsonObject { ["executed"] = true, ["action"] = target };
        if (plan.ReadBack is { } readBack) {
            try {
                extra["now"] = await readBack(client, cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is ConnectSecureApiException or ToolInputException or HttpRequestException) {
                extra["now"] = "The change was sent, but reading the record back failed. Check it before trying again.";
            }
            await client.InvalidateCacheAsync([ConnectSecureCacheTags.Resource(plan.CacheArea)], cancellationToken).ConfigureAwait(false);
        }
        return RenderData(result, extra: extra);
    }
}
