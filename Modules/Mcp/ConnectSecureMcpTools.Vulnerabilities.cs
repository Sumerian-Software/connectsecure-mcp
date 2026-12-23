using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    private static readonly string[] ProblemFields = [
        "problem_name", "severity", "base_score", "epss_score", "description", "software_name", "affected_assets", "affected_companies",
        "first_vul_discovered", "unconfirmed"
    ];

    private static readonly string[] ProblemAssetFields = [
        "id", "host_name", "ip", "company_id", "company_name", "agent_id", "os_version", "os_build", "importance", "online_status", "unconfirmed"
    ];

    private static readonly string[] RemediationFields = [
        "solution_id", "product", "fix", "url", "os_name", "severity", "remediation_action", "is_patchable", "critical_problems",
        "high_problems", "medium_problems", "low_problems", "total_problems", "epss_vuls", "affected_assets", "asset_ids"
    ];

    private static readonly string[] PendingPatchFields = [
        "os_name", "os_version", "fix", "url", "affected_assets", "affected_companies", "asset_ids", "company_ids"
    ];

    private static readonly string[] SuppressionFields = [
        "id", "problem_id", "problem_name", "software_names", "suppression_status", "reason", "suppress_comments", "suppressed_on",
        "suppressed_till", "requested_by", "approved_by", "company_id", "company_name", "asset_id", "asset_name"
    ];

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List problems (vulnerabilities such as CVEs) across the user's companies with severity, CVSS and EPSS scores and how many assets " +
                 "and companies each affects, highest score first. Next: cs_list_problem_assets for where, cs_get_cve for details and fixes.")]
    public static Task<string> CsListProblems(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional company id")] long? company_id = null,
        [Description("Optional comma-separated severities: critical, high, medium, low. Rows then leave out software names and first-seen dates")] string? severity = null,
        [Description("Optional text to find in the problem's name, e.g. CVE-2026")] string? search = null,
        [Description("Only problems with at least this EPSS score")] double? min_epss = null,
        [Description("Max problems to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            // problems_summary can take over a minute to filter by severity.
            new ListQuery(Blank(severity) is null ? "/r/report_queries/problems_summary" : "/r/report_queries/vulnerabilities_details", ConnectSecureCacheTags.VulnerabilitiesArea) {
                Where = new SqlCondition()
                    .Equal("company_id", OptionalId(company_id, "company_id"))
                    .In("severity", ParseSeverities(severity))
                    .AtLeast("epss_score", min_epss)
                    .Contains(search, "problem_name"),
                OrderBy = "base_score desc",
                Limit = limit,
                Skip = skip
            }, "problems", ProblemFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List the assets a problem (e.g. a CVE) affects.")]
    public static Task<string> CsListProblemAssets(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Problem name exactly as cs_list_problems gives it, e.g. CVE-2026-12345")] string problem_name,
        [Description("Optional company id")] long? company_id = null,
        [Description("Max assets to return (1-500, default 100)")] int limit = 100,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            new ListQuery("/r/report_queries/problems_summary_asset_details", ConnectSecureCacheTags.VulnerabilitiesArea) {
                Where = new SqlCondition().Equal("problem_name", Required(problem_name, "problem_name"))
                    .Equal("company_id", OptionalId(company_id, "company_id")),
                Limit = limit,
                Skip = skip
            }, "assets", ProblemAssetFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Read a CVE as ConnectSecure sees it: scores, description, affected assets and software in this tenant, and available fixes.")]
    public static Task<string> CsGetCve(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("CVE id, e.g. CVE-2026-12345")] string cve,
        CancellationToken cancellationToken = default) {
        var id = Required(cve, "cve").ToUpperInvariant();
        var parts = id.Split('-');
        if (parts is not ["CVE", { Length: 4 } year, { Length: >= 4 and <= 10 } number] || !year.All(char.IsAsciiDigit) || !number.All(char.IsAsciiDigit)) {
            throw new ToolInputException("cve must look like CVE-2026-12345");
        }
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var data = await client.GetCachedAsync<JsonElement>(ConnectSecureCacheTier.List, "/r/cve/report",
                new Dictionary<string, string>(StringComparer.Ordinal) { ["cve"] = id },
                [ConnectSecureCacheTags.Collection(ConnectSecureCacheTags.VulnerabilitiesArea)], cancellationToken).ConfigureAwait(false);
            return Rows(data) is [var report, ..]
                ? RenderData(report)
                : throw new ToolInputException($"ConnectSecure has no report for {id}");
        }, cancellationToken);
    }

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("The remediation plan for one company: which product updates and fixes remove the most problems, with the assets each applies to.")]
    public static Task<string> CsListRemediations(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Company id from cs_list_companies")] long company_id,
        [Description("Optional text to find in the product or fix")] string? search = null,
        [Description("Max rows to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) {
        var company = Positive(company_id, "company_id");
        var size = Limit(limit);
        if (skip < 0) {
            throw new ToolInputException("skip must be 0 or more");
        }
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var plan = await RemediationPlanAsync(client, company, cancellationToken).ConfigureAwait(false);
            var matches = Blank(search) is { } text
                ? [.. plan.Where(r => Has(r, "product", text) || Has(r, "fix", text))]
                : plan;
            List<JsonElement> page = [.. matches.Skip(skip).Take(size)];
            return RenderRows("remediations", page, RemediationFields, null, matches.Count, skip: skip, pageFull: page.Count >= size);
        }, cancellationToken);

        static bool Has(JsonElement row, string field, string text) =>
            Str(row, field)?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>A company's whole remediation plan, most problems first. ConnectSecure ignores <c>condition</c> on this endpoint.</summary>
    private static async Task<List<JsonElement>> RemediationPlanAsync(ConnectSecureClient client, long companyId, CancellationToken cancellationToken) {
        var plan = new List<JsonElement>();
        while (true) {
            var (rows, _) = await QueryAsync(client, new ListQuery("/r/report_queries/remediation_plan_by_company", ConnectSecureCacheTags.VulnerabilitiesArea) {
                Parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["company_id"] = Text(companyId) },
                OrderBy = "solution_id asc",
                Limit = MaxListLimit,
                Skip = plan.Count
            }, cancellationToken).ConfigureAwait(false);
            plan.AddRange(rows);
            if (rows.Count < MaxListLimit) {
                return [.. plan.OrderByDescending(r => Int(r, "total_problems") ?? 0).ThenBy(r => Str(r, "product"), StringComparer.OrdinalIgnoreCase)];
            }
        }
    }

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List operating system patches that are missing, with how many assets and companies need each.")]
    public static Task<string> CsListPendingPatches(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Only patches pending for at least this many days (0 for all, the default)")] int num_days = 0,
        [Description("Optional text to find in the operating system's name")] string? search = null,
        [Description("Max rows to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            new ListQuery("/r/report_queries/os_pending_patches", ConnectSecureCacheTags.VulnerabilitiesArea) {
                Parameters = new Dictionary<string, string>(StringComparer.Ordinal) {
                    ["num_days"] = num_days is >= 0 and <= 3650 ? Text(num_days) : throw new ToolInputException("num_days must be 0-3650")
                },
                Where = new SqlCondition().Contains(search, "os_name"),
                Limit = limit,
                Skip = skip
            }, "patches", PendingPatchFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List suppressed problems (accepted risks) with their reason, status, who asked and approved, and when they end.")]
    public static Task<string> CsListSuppressions(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional company id")] long? company_id = null,
        [Description("Max rows to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            new ListQuery("/r/asset/suppress_vulnerability", ConnectSecureCacheTags.VulnerabilitiesArea) {
                Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")),
                OrderBy = "updated desc",
                Limit = limit,
                Skip = skip
            }, "suppressions", SuppressionFields, cancellationToken);
}
