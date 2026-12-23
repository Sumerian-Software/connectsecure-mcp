using System.ComponentModel;
using System.Globalization;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Proposals;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Events;
using ConnectSecureMcp.Modules.ConnectSecure.Services;
using ConnectSecureMcp.Modules.Triggers;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// MCP resources and resource templates for ConnectSecure companies, assets, the event inbox and
/// trigger routes, gated by <see cref="McpToolsets"/>.
/// </summary>
[McpServerResourceType]
internal sealed class ConnectSecureMcpResources {
    internal const string EventsInboxUri = "cs://events/inbox";
    internal const string TriggersRoutesUri = "cs://triggers/routes";
    internal const string ProposalsUri = "cs://proposals";
    internal const string AssetTemplate = "cs://assets/{id}";
    internal const string CompanyTemplate = "cs://companies/{id}";

    internal const string EventsInboxName = "events_inbox";
    internal const string TriggersRoutesName = "triggers_routes";
    internal const string ProposalsName = "proposals";
    internal const string AssetName = "asset";
    internal const string CompanyName = "company";

    internal static readonly IReadOnlyDictionary<string, string> ResourceToolsets =
        new Dictionary<string, string>(StringComparer.Ordinal) {
            [EventsInboxName] = McpToolsets.Events,
            [TriggersRoutesName] = McpToolsets.Triggers,
            [ProposalsName] = McpToolsets.Proposals,
            [AssetName] = McpToolsets.Assets,
            [CompanyName] = McpToolsets.Companies
        };

    internal static bool IsNameAllowed(string? name, McpToolsets toolsets) =>
        name is not null
        && ResourceToolsets.TryGetValue(name, out var required)
        && toolsets.EnabledToolsets.Contains(required);

    internal static bool IsUriAllowed(string? uri, McpToolsets toolsets) =>
        RequiredToolsetForUri(uri) is { } required && toolsets.EnabledToolsets.Contains(required);

    internal static string? RequiredToolsetForUri(string? uri) {
        if (string.IsNullOrWhiteSpace(uri)) {
            return null;
        }
        return uri switch {
            EventsInboxUri => McpToolsets.Events,
            TriggersRoutesUri => McpToolsets.Triggers,
            ProposalsUri => McpToolsets.Proposals,
            _ when uri.StartsWith("cs://assets/", StringComparison.Ordinal) => McpToolsets.Assets,
            _ when uri.StartsWith("cs://companies/", StringComparison.Ordinal) => McpToolsets.Companies,
            _ => null
        };
    }

    internal static string AssetUri(string assetId) => $"cs://assets/{Uri.EscapeDataString(assetId)}";
    internal static string CompanyUri(long id) => $"cs://companies/{id.ToString(CultureInfo.InvariantCulture)}";

    [McpServerResource(UriTemplate = EventsInboxUri, Name = EventsInboxName, Title = "ConnectSecure Alert Event Inbox", MimeType = "application/json")]
    [Description("Open ConnectSecure alert webhook events (oldest first, ids and alert classification only).")]
    public static async Task<ResourceContents> ReadEventsInbox(
        IEventInbox inbox,
        EventInboxOptions options,
        ConnectSecureSettings config,
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        CancellationToken cancellationToken) {
        var json = await ConnectSecureMcpTools.CsEventsList(inbox, options, config, clientFactory, httpContextAccessor, appConfig,
                limit: 50, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return Text(EventsInboxUri, "application/json", json);
    }

    [McpServerResource(UriTemplate = TriggersRoutesUri, Name = TriggersRoutesName, Title = "Outbound Event & Cron Triggers", MimeType = "application/json")]
    [Description("Configured outbound event and cron triggers from CS_TRIGGERS_FILE (secrets redacted).")]
    public static ResourceContents ReadTriggersRoutes(TriggerOptions options) {
        var json = ConnectSecureMcpTools.CsTriggersList(options);
        return Text(TriggersRoutesUri, "application/json", json);
    }

    [McpServerResource(UriTemplate = ProposalsUri, Name = ProposalsName, Title = "ConnectSecure Proposals", MimeType = "application/json")]
    [Description("Pending proposals waiting for a person to approve or reject them, newest first.")]
    public static async Task<ResourceContents> ReadProposals(
        IProposalStore store,
        ConnectSecureSettings config,
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        CancellationToken cancellationToken) {
        var json = await ConnectSecureMcpTools.CsProposalList(store, config, clientFactory, httpContextAccessor, appConfig, limit: 50,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return Text(ProposalsUri, "application/json", json);
    }

    [McpServerResource(UriTemplate = AssetTemplate, Name = AssetName, Title = "ConnectSecure Asset", MimeType = "application/json")]
    [Description("Read a ConnectSecure asset (computer, server or network device) by id.")]
    public static Task<ResourceContents> ReadAsset(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        long id,
        CancellationToken cancellationToken) =>
        ReadEntityAsync(clientFactory, httpContextAccessor, appConfig, AssetUri(id.ToString(CultureInfo.InvariantCulture)), "/r/asset/asset_view",
            ConnectSecureCacheTags.AssetsArea, Positive(id, "asset id"), "asset", ConnectSecureMcpTools.AssetDetailFields, cancellationToken);

    [McpServerResource(UriTemplate = CompanyTemplate, Name = CompanyName, Title = "ConnectSecure Company", MimeType = "application/json")]
    [Description("Read a ConnectSecure company (customer) by id.")]
    public static Task<ResourceContents> ReadCompany(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        long id,
        CancellationToken cancellationToken) =>
        ReadEntityAsync(clientFactory, httpContextAccessor, appConfig, CompanyUri(id), "/r/company/companies",
            ConnectSecureCacheTags.CompaniesArea, Positive(id, "company id"), "company", ConnectSecureMcpTools.CompanyFields, cancellationToken);

    private static async Task<ResourceContents> ReadEntityAsync(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        string uri,
        string path,
        string area,
        long id,
        string what,
        string[] fields,
        CancellationToken cancellationToken) {
        var client = await RequireClientAsync(clientFactory, httpContextAccessor, appConfig, cancellationToken).ConfigureAwait(false);
        try {
            var record = await ConnectSecureMcpTools.RecordAsync(client, path, area, id, what, cancellationToken).ConfigureAwait(false);
            return Text(uri, "application/json", ConnectSecureMcpTools.RenderData(record, fields));
        } catch (Exception ex) when (ex is ConnectSecureApiException or ToolInputException) {
            throw new McpException($"ConnectSecure error: {ex.Message}");
        } catch (UnauthorizedAccessException) {
            throw new McpException($"Authentication required. Sign in at {ConnectSecureMcpConstants.GetLoginUrl(appConfig)}");
        }
    }

    private static async Task<ConnectSecureClient> RequireClientAsync(
        ConnectSecureClientFactory clientFactory,
        IHttpContextAccessor? httpContextAccessor,
        AppConfig appConfig,
        CancellationToken cancellationToken) {
        var client = await clientFactory.CreateClientAsync(httpContextAccessor?.HttpContext, cancellationToken).ConfigureAwait(false);
        return client ?? throw new McpException($"Authentication required. Sign in at {ConnectSecureMcpConstants.GetLoginUrl(appConfig)}");
    }

    private static long Positive(long id, string label) =>
        id > 0 ? id : throw new McpException($"{label} must be a positive integer.");

    private static TextResourceContents Text(string uri, string mimeType, string text) => new() {
        Uri = uri,
        MimeType = mimeType,
        Text = text
    };
}
