using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    private static readonly string[] JobFields = [
        "job_id", "type", "name", "status", "description", "company_id", "company_name", "agent_id", "agent_host_name", "created", "updated"
    ];

    private static readonly string[] ReportJobFields = ["job_id", "type", "status", "description", "company_id", "company_name", "created", "updated"];

    private static readonly string[] EventTicketFields = [
        "ticket_id", "ticket_number", "status", "company_id", "asset_ids", "event_ids", "source_ids", "software_ids"
    ];

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List ConnectSecure jobs (scans, patches, syncs), newest first, with status. Use it to follow a scan or patch you started.")]
    public static Task<string> CsListJobs(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional company id")] long? company_id = null,
        [Description("Optional text to find in the job's type, status or description")] string? search = null,
        [Description("Max jobs to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig, new ListQuery("/r/company/jobs_view", ConnectSecureCacheTags.JobsArea) {
            Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")).Contains(search, "type", "status", "description"),
            OrderBy = "updated desc",
            Limit = limit,
            Skip = skip
        }, "jobs", JobFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List tickets ConnectSecure raised from events (through a PSA integration) with the assets and problems behind them.")]
    public static Task<string> CsListEventTickets(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional company id")] long? company_id = null,
        [Description("Max tickets to return (1-500, default 50)")] int limit = 50,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig, new ListQuery("/report_queries/event_tickets", ConnectSecureCacheTags.CompaniesArea) {
            Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")),
            Limit = limit,
            Skip = skip
        }, "tickets", EventTicketFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List the standard reports ConnectSecure can create, by section, with the id of each file format. cs_create_report takes that id.")]
    public static Task<string> CsListReports(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("true for reports over all companies, false (default) for reports on one company")] bool is_global = false,
        CancellationToken cancellationToken = default) =>
        WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var sections = await StandardReportsAsync(client, is_global, cancellationToken).ConfigureAwait(false);
            return RenderRows("sections", sections, null);
        }, cancellationToken);

    [McpServerTool(ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Create a report for one company. Returns a job_id: check it with cs_list_report_jobs, and when its status is Completed get the file with cs_get_report_link.")]
    public static Task<string> CsCreateReport(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        ApiPolicy policy,
        [Description("Company id from cs_list_companies")] long company_id,
        [Description("Report id for the wanted file format, from cs_list_reports")] string report_id,
        CancellationToken cancellationToken = default) {
        RequireWritable(policy);
        var plan = CreateReportPlan(company_id, report_id);
        if (policy.OperatorDenial(plan.Method, plan.Path) is { } denial) {
            throw new ToolInputException($"not allowed: {denial}");
        }
        return WithClient(clientFactory, httpContextAccessor, appConfig,
            client => ExecutePlanAsync(client, plan, plan.Summary, cancellationToken), cancellationToken);
    }

    internal static WritePlan CreateReportPlan(long company_id, string report_id) {
        var company = Positive(company_id, "company_id");
        var id = Required(report_id, "report_id");
        return new WritePlan("POST", "/report_builder/create_report_job", null, $"create report {id} for company {Text(company)}") {
            CacheArea = ConnectSecureCacheTags.ReportsArea,
            PrepareBody = async (client, ct) => {
                var record = await RecordAsync(client, "/r/company/companies", ConnectSecureCacheTags.CompaniesArea, company, "company", ct).ConfigureAwait(false);
                var (title, type) = FindReport(await StandardReportsAsync(client, false, ct).ConfigureAwait(false), id)
                    ?? throw new ToolInputException($"cs_list_reports has no report with id {id}");
                return new {
                    company_id = company,
                    company_name = Str(record, "name"),
                    reportId = id,
                    // The portal names a report by its title without the spaces.
                    reportName = title.Replace(" ", "", StringComparison.Ordinal),
                    reportType = "Standard",
                    fileType = type,
                    isGlobal = false,
                    isFilter = true,
                    reportFilter = new { }
                };
            }
        };
    }

    private static async Task<List<JsonElement>> StandardReportsAsync(ConnectSecureClient client, bool isGlobal, CancellationToken cancellationToken) {
        var data = await client.GetCachedAsync<JsonElement>(ConnectSecureCacheTier.Reference, "/report_builder/standard_reports",
            new Dictionary<string, string>(StringComparer.Ordinal) { ["isGlobal"] = isGlobal ? "true" : "false" },
            [ConnectSecureCacheTags.Collection(ConnectSecureCacheTags.ReportsArea)], cancellationToken).ConfigureAwait(false);
        return data.ValueKind == JsonValueKind.Object && data.TryGetProperty("message", out var sections) ? Rows(sections) : [];
    }

    internal static (string Title, string FileType)? FindReport(IEnumerable<JsonElement> sections, string id) {
        foreach (var report in sections.SelectMany(s => Children(s, "Reports"))) {
            foreach (var format in Children(report, "reports")) {
                if (string.Equals(Str(format, "id"), id, StringComparison.OrdinalIgnoreCase) && Str(report, "title") is { } title && Str(format, "reportType") is { } type) {
                    return (title, type);
                }
            }
        }
        return null;
    }

    private static JsonElement[] Children(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array ? [.. list.EnumerateArray()] : [];

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List report jobs, newest first, with their status.")]
    public static Task<string> CsListReportJobs(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Optional company id")] long? company_id = null,
        [Description("Optional job_id from cs_create_report")] string? job_id = null,
        [Description("Max jobs to return (1-500, default 25)")] int limit = 25,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig, new ListQuery("/r/company/report_jobs_view", ConnectSecureCacheTags.ReportsArea) {
            Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")).Equal("job_id", job_id),
            OrderBy = "updated desc",
            Limit = limit,
            Skip = skip
        }, "report_jobs", ReportJobFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Get the download link of a finished report. Anyone with the link may be able to open the report: give it only to the user.")]
    public static Task<string> CsGetReportLink(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("job_id from cs_create_report or cs_list_report_jobs")] string job_id,
        [Description("true for a report over all companies")] bool is_global = false,
        CancellationToken cancellationToken = default) {
        var id = Required(job_id, "job_id");
        return WithClient(clientFactory, httpContextAccessor, appConfig, async client => {
            var data = await client.GetAsync<JsonElement>("/report_builder/get_report_link", new Dictionary<string, string>(StringComparer.Ordinal) {
                ["job_id"] = id,
                ["isGlobal"] = is_global ? "true" : "false"
            }, cancellationToken).ConfigureAwait(false);
            return ToJson(new { job_id = id, download_link = Str(data, "message") });
        }, cancellationToken);
    }
}
