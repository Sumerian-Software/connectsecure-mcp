using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    internal static readonly string[] CompanyFields = [
        "id", "name", "description", "domain", "customer_name", "tags", "is_assessment", "address_city", "address_state", "address_country", "created"
    ];

    private static readonly string[] CompanyStatsFields = [
        "date", "total_assets", "total_assets_external", "asset_vul_stats", "external_asset_vul_stats", "asset_problem_stats",
        "external_asset_problem_stats", "ad_problem_stats", "compliance_stats", "ad_last_scan_time", "updated"
    ];

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List the ConnectSecure companies (customers) the user can see, with their ids. Most other tools take a company_id from here.")]
    public static Task<string> CsListCompanies(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional text to find in the company's name or domain")] string? search = null,
        [Description("Max companies to return (1-500, default 100)")] int limit = 100,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig, new ListQuery("/r/company/companies", ConnectSecureCacheTags.CompaniesArea) {
            Where = new SqlCondition().Contains(search, "name", "domain"),
            OrderBy = "name asc",
            Limit = limit,
            Skip = skip
        }, "companies", CompanyFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Read one company with its latest statistics: asset counts, vulnerabilities and problems by severity, and compliance totals.")]
    public static Task<string> CsGetCompany(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Company id from cs_list_companies")] long company_id,
        CancellationToken cancellationToken = default) {
        var id = Positive(company_id, "company_id");
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var company = await RecordAsync(client, "/r/company/companies", ConnectSecureCacheTags.CompaniesArea, id, "company", cancellationToken)
                .ConfigureAwait(false);
            var (stats, _) = await QueryAsync(client, new ListQuery("/r/company/company_stats", ConnectSecureCacheTags.CompaniesArea) {
                Where = new SqlCondition().Equal("company_id", id),
                OrderBy = "updated desc",
                Limit = 1
            }, cancellationToken).ConfigureAwait(false);
            var extra = new JsonObject {
                ["stats"] = stats.Count > 0 ? JsonSerializer.SerializeToNode(TrimFields(stats[0], CompanyStatsFields)) : null
            };
            return RenderData(company, CompanyFields, extra);
        }, cancellationToken);
    }

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Risk score per company, highest first, to see which customers need attention.")]
    public static Task<string> CsRiskSummary(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional text to find in the company's name")] string? company_name = null,
        [Description("Max companies to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) {
        var max = Limit(limit);
        var offset = skip >= 0 ? skip : throw new ToolInputException("skip must be 0 or more");
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            // ConnectSecure answers with one row holding a {company name: score} object, whatever order or page is asked for.
            var (rows, _) = await QueryAsync(client, new ListQuery("/r/report_queries/risk_score", ConnectSecureCacheTags.AssetsArea), cancellationToken)
                .ConfigureAwait(false);
            var scores = rows.Where(r => r.ValueKind == JsonValueKind.Object && r.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object)
                .SelectMany(r => r.GetProperty("result").EnumerateObject())
                .Where(p => p.Value.ValueKind == JsonValueKind.Number)
                .Where(p => Blank(company_name) is not { } text || p.Name.Contains(text, StringComparison.OrdinalIgnoreCase))
                .Select(p => (Name: p.Name, Score: p.Value.GetDouble()))
                .OrderByDescending(p => p.Score).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var page = scores.Skip(offset).Take(max).Select(p => JsonSerializer.SerializeToElement(new { company_name = p.Name, risk_score = p.Score })).ToList();
            return RenderRows("companies", page, null, total: scores.Count, skip: offset);
        }, cancellationToken);
    }
}
