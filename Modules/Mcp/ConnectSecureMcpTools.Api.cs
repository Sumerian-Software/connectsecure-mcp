using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    [McpServerTool(Name = ApiRawAccess.SearchTool, ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Search ConnectSecure's REST API operations (from its bundled OpenAPI spec) for anything the typed tools don't cover. " +
                 "Ranks by path, area and alias, summary and parameter names; returns about 10 hits with op id, risk tier, a one-line summary " +
                 "and whether this server's policy allows it. Next: cs_api_describe, then cs_api_get (reads) or cs_api_invoke (writes).")]
    public static string CsApiSearch(
        ApiRawAccess api,
        [Description("What to find, e.g. \"firewall rules\", \"active directory users\", \"scheduler\"")] string query,
        [Description("Optional area name or alias, e.g. companies, assets, vulnerabilities, compliance, active-directory, integrations")] string? area = null,
        [Description("Optional method filter: GET, POST, PUT, PATCH or DELETE")] string? method = null,
        [Description("Optional highest risk tier to include: read, read-sensitive, write, side-effect, admin, destructive, blocked")] string? tier = null) =>
        api.Search(query, area, method, tier);

    [McpServerTool(Name = ApiRawAccess.DescribeTool, ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Describe one ConnectSecure REST operation: path and query parameters, paging style, response wrapper key, and the request body's fields. " +
                 "Large schemas show common fields first plus a count; pass fields to filter by substring.")]
    public static string CsApiDescribe(
        ApiRawAccess api,
        [Description("Operation id from cs_api_search, e.g. \"GET /r/company/companies/{id}\"; a concrete path such as \"GET /r/company/companies/3\" works too")] string op,
        [Description("Optional substring to filter parameters and body fields, e.g. \"email\"")] string? fields = null) =>
        api.Describe(op, fields);

    [McpServerTool(Name = ApiRawAccess.GetTool, ReadOnly = true, Idempotent = true, OpenWorld = true)]
    [Description("GET any ConnectSecure REST endpoint in the API catalog, under this server's policy. Secret-like fields (passwords, tokens, keys) are redacted. " +
                 "Reads are cached like the typed tools; sensitive reads never are. Large responses are trimmed with a note.")]
    public static async Task<string> CsApiGet(
        ApiRawAccess api,
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("ConnectSecure path without a trailing '/', e.g. /r/company/companies/3 or /r/asset/firewall_rules")] string endpoint,
        [Description("Optional query parameters as a JSON object or a query string. condition is a SQL-like filter, e.g. {\"condition\":\"company_id=3\",\"order_by\":\"updated desc\"}")] JsonElement? query = null,
        [Description("Page number from 1, sent as skip and limit")] int? page = null,
        [Description("Rows per page (max 100, default 50)")] int? page_size = null,
        CancellationToken cancellationToken = default) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client == null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        return await api.GetAsync(client, endpoint, query, page, page_size, cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = ApiRawAccess.InvokeTool, Destructive = true, ReadOnly = false, Idempotent = false, OpenWorld = true)]
    [Description("POST, PUT, PATCH or DELETE to a ConnectSecure REST endpoint in the API catalog, under this server's write policy. The body is checked " +
                 "against the catalog: where the schema lists every field, unknown properties are refused with suggestions; types are checked. " +
                 "Creates are POST and updates PATCH on /w/ paths, usually with the record under data; deletes are /d/ paths. Plain writes run at once. " +
                 "Scans, patches, schedules, admin changes and deletes need the user's confirmation: the client asks them when it can; " +
                 "otherwise the first call returns a dry run with a confirmation_token and changes nothing; show it to the user, then repeat " +
                 "the identical call with confirm=true and the token. Pass confirm=false for a dry run of any write.")]
    public static async Task<string> CsApiInvoke(
        ApiRawAccess api,
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        [Description("ConnectSecure path without a trailing '/', e.g. /w/company/tags or /d/company/tags/3")] string endpoint,
        [Description("POST, PUT, PATCH or DELETE")] string method,
        [Description("JSON body object; omit when the endpoint takes none")] JsonElement? body = null,
        [Description("true to execute with confirmation_token; false for a dry run only")] bool? confirm = null,
        [Description("Token from a previous dry run of this exact request")] string? confirmation_token = null,
        RequestContext<CallToolRequestParams>? context = null,
        CancellationToken cancellationToken = default) {
        var client = await clientFactory.CreateClientAsync(GetContext(httpContextAccessor), cancellationToken).ConfigureAwait(false);
        if (client == null) {
            return ConnectSecureMcpConstants.AuthRequiredMessage(appConfig);
        }
        if (!McpInteractions.CanAsk(context?.Server)) {
            var direct = await api.InvokeAsync(client, endpoint, method, body, confirm, confirmation_token, cancellationToken).ConfigureAwait(false);
            return api.Policy.Options.RequireHumanConfirmation
                ? McpInteractions.WithoutConfirmationToken(direct, NoHumanConfirmation)
                : direct;
        }

        // The client can ask the user, so a model-supplied confirm or token never approves a write on its own.
        var result = await api.InvokeAsync(client, endpoint, method, body, confirm == false ? false : null, null, cancellationToken).ConfigureAwait(false);
        if (confirm == false || !McpInteractions.TryExtractPendingConfirmation(result, out var pendingToken, out var summary)) {
            return McpInteractions.WithoutConfirmationToken(result, "Nothing was changed. Call again without confirm=false to ask the user.");
        }
        var outcome = await McpInteractions.TryConfirmAsync(context, summary, () => pendingToken, cancellationToken).ConfigureAwait(false);
        return outcome == ElicitationOutcome.Confirmed
            ? await api.InvokeAsync(client, endpoint, method, body, confirm: true,
                confirmationToken: McpInteractions.ApprovalToken(context) ?? pendingToken, cancellationToken).ConfigureAwait(false)
            : McpInteractions.WithoutConfirmationToken(result,
                outcome == ElicitationOutcome.Declined ? "The user declined. Nothing was changed." : PromptFailed);
    }

    internal const string PromptFailed = "Nothing was changed. The MCP client couldn't show its confirmation prompt; try again.";

    internal const string NoHumanConfirmation =
        "Nothing was changed. This server requires a person to confirm this write, and this MCP client can't ask them " +
        "(no elicitation support). Make the change in ConnectSecure, or use a client that supports confirmation prompts.";
}
