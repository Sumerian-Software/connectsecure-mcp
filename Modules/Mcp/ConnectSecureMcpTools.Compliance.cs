using System.ComponentModel;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    private static readonly string[] ComplianceTypeFields = ["name", "table_name", "value"];

    private static readonly string[] ComplianceSectionFields = [
        "section", "compliant_count", "non_compliant_count", "manual_compliant_count", "manual_non_compliant_count", "asset_count", "company_count"
    ];

    private static readonly string[] ComplianceAssetFields = ["id", "host_name", "ip", "company_name", "compliance_id", "compliance_status", "importance"];

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List the compliance standards ConnectSecure checks (CIS, NIST, HIPAA, PCI DSS and others). table_name is the compliance_type other tools take, and value lists the platforms it has checks for.")]
    public static Task<string> CsListComplianceTypes(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig, new ListQuery("/r/compliance/types", ConnectSecureCacheTags.ComplianceArea) {
            Tier = ConnectSecureCacheTier.Reference,
            Limit = MaxListLimit
        }, "types", ComplianceTypeFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("Compliant and non-compliant counts per section of a standard, most failures first.")]
    public static Task<string> CsGetComplianceSummary(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Standard: a table_name from cs_list_compliance_types, e.g. cis")] string compliance_type,
        [Description("Platform from the standard's value list, e.g. windows_server or windows_desktop")] string platform,
        [Description("Optional company id")] long? company_id = null,
        [Description("Max sections to return (1-500, default 100)")] int limit = 100,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            new ListQuery("/r/report_queries/compliance_check_count", ConnectSecureCacheTags.ComplianceArea) {
                Parameters = new Dictionary<string, string>(StringComparer.Ordinal) {
                    ["compliance_type"] = Required(compliance_type, "compliance_type"),
                    ["platform"] = Required(platform, "platform")
                },
                Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")),
                OrderBy = "non_compliant_count desc",
                Limit = limit,
                Skip = skip
            }, "sections", ComplianceSectionFields, cancellationToken);

    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("List the assets checked for one section of a standard and whether each complies.")]
    public static Task<string> CsListComplianceAssets(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("Standard: a table_name from cs_list_compliance_types, e.g. cis")] string compliance_type,
        [Description("Section, as cs_get_compliance_summary gives it")] string section,
        [Description("Platform from the standard's value list, e.g. windows_server or windows_desktop")] string platform,
        [Description("Optional company id")] long? company_id = null,
        [Description("Max assets to return (1-500, default 100)")] int limit = 100,
        [Description("Rows to skip, for the next page")] int skip = 0,
        CancellationToken cancellationToken = default) =>
        ListAsync(clientFactory, httpContextAccessor, appConfig,
            new ListQuery("/r/report_queries/compliance_check_asset_count", ConnectSecureCacheTags.ComplianceArea) {
                Parameters = new Dictionary<string, string>(StringComparer.Ordinal) {
                    ["compliance_type"] = Required(compliance_type, "compliance_type"),
                    ["section"] = Required(section, "section"),
                    ["platform"] = Required(platform, "platform")
                },
                Where = new SqlCondition().Equal("company_id", OptionalId(company_id, "company_id")),
                Limit = limit,
                Skip = skip
            }, "assets", ComplianceAssetFields, cancellationToken);
}
