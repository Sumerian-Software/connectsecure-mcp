using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Server;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Common.Security;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Events;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;
using ConnectSecureMcp.Modules.Triggers;

namespace ConnectSecureMcp.Modules.Mcp;

internal partial class ConnectSecureMcpTools {
    [McpServerTool(ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("List configured outbound event and cron triggers from CS_TRIGGERS_FILE (secrets redacted, showing next scheduled run in UTC).")]
    public static string CsTriggersList(
        TriggerOptions options,
        TimeProvider? clock = null) {
        if (!options.Enabled) {
            return JsonSerializer.Serialize(new {
                configured = false,
                count = 0,
                triggers = Array.Empty<object>(),
                message = $"No triggers are configured ({TriggerOptions.FileEnv} is not set, or this is desktop stdio mode)."
            }, EventJsonOptions);
        }

        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var items = options.Triggers.Select(t => new {
            name = t.Name,
            enabled = t.Enabled,
            kind = t.Kind switch {
                TriggerKind.Schedule => "schedule",
                TriggerKind.OnDemand => "on_demand",
                _ => "event"
            },
            description = t.Description,
            events = t.Events?.OrderBy(e => e, StringComparer.Ordinal).ToArray(),
            record_types = t.RecordTypes?.OrderBy(r => r, StringComparer.Ordinal).ToArray(),
            conditions = t.Conditions.HasAny ? new {
                severities = Sorted(t.Conditions.Severities),
                alert_types = Sorted(t.Conditions.AlertTypes),
                asset_ids = Sorted(t.Conditions.AssetIds),
                exclude_severities = Sorted(t.Conditions.ExcludeSeverities),
                exclude_alert_types = Sorted(t.Conditions.ExcludeAlertTypes),
                exclude_asset_ids = Sorted(t.Conditions.ExcludeAssetIds)
            } : null,
            schedule = t.Schedule,
            timezone = t.Kind == TriggerKind.Schedule ? t.ResolvedTimeZone.Id : null,
            next_run_utc = t.Enabled && t.ParsedSchedule is not null
                ? t.ParsedSchedule.NextOccurrence(now, t.ResolvedTimeZone)?.ToString("O")
                : null,
            target_host = t.TargetUrl.GetLeftPart(UriPartial.Authority),
            signed = t.SigningSecretEnv is not null,
            authenticated = t.AuthHeaderEnv is not null,
            skill = t.Skill,
            metadata = t.Metadata
        }).ToList();

        return JsonSerializer.Serialize(new {
            configured = true,
            count = items.Count,
            triggers = items
        }, EventJsonOptions);
    }

    [McpServerTool(ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Manually test or fire a configured outbound trigger. Defaults to dry_run=true (returns the CloudEvent payload without sending HTTP). " +
                 "dry_run=false dispatches it after the user confirms, where the client can ask them.")]
    public static async Task<string> CsTriggerFire(
        AppConfig appConfig,
        ConnectSecureSettings settings,
        TriggerOptions options,
        TriggerDispatcher dispatcher,
        [Description("Name of the trigger from cs_triggers_list")] string name,
        [Description("Optional alert id for event triggers")] long? record_id = null,
        [Description("Optional record type for event triggers: alert (default) or agent")] string? record_type = null,
        [Description("Optional asset_id for event triggers")] string? asset_id = null,
        [Description("Optional event name for event triggers: alert.failure (default) or alert.resolved")] string? event_name = null,
        [Description("When true (default), previews the CloudEvent without making an outbound HTTP request")] bool dry_run = true,
        TimeProvider? clock = null,
        ApiPolicy? policy = null,
        TriggerManualFireLimiter? limiter = null,
        McpServer? server = null,
        ConnectSecureClientFactory? clientFactory = null,
        IHttpContextAccessor? httpContextAccessor = null,
        CancellationToken cancellationToken = default) {
        if (!options.Enabled) {
            return JsonSerializer.Serialize(new {
                configured = false,
                message = $"No triggers are configured ({TriggerOptions.FileEnv} is not set, or this is desktop stdio mode)."
            }, EventJsonOptions);
        }

        var cleanName = Blank(name) ?? throw new ToolInputException("name is required");
        var trigger = options.Triggers.FirstOrDefault(t => string.Equals(t.Name, cleanName, StringComparison.Ordinal))
            ?? throw new ToolInputException($"Unknown trigger '{cleanName}'. Call cs_triggers_list to see configured triggers.");

        if (record_id is <= 0) {
            throw new ToolInputException("record_id must be a positive integer");
        }
        var cleanAssetId = Blank(asset_id) is { } rawAsset ? AssetId(rawAsset) : null;
        var cleanEvent = Blank(event_name)?.ToLowerInvariant();
        if (cleanEvent is not null && !EventInboxDeliveries.KnownEvents.Contains(cleanEvent, StringComparer.Ordinal)) {
            throw new ToolInputException($"event_name must be one of {string.Join(", ", EventInboxDeliveries.KnownEvents)}");
        }

        var effectiveRecordType = Blank(record_type)?.ToLowerInvariant()
            ?? trigger.RecordTypes?.FirstOrDefault()
            ?? "alert";
        if (!EventInboxDeliveries.RecordTypes.Contains(effectiveRecordType, StringComparer.Ordinal) || effectiveRecordType == "unknown") {
            throw new ToolInputException("record_type must be alert or asset");
        }

        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var tenant = ConnectSecureReadCache.TenantKey(settings);
        string cloudEventId;
        string jsonBody;

        if (trigger.Kind == TriggerKind.Schedule) {
            (cloudEventId, jsonBody) = TriggerCloudEvent.BuildForSchedule(appConfig, tenant, trigger, now, manual: true);
        } else if (trigger.Kind == TriggerKind.OnDemand && record_id is null && Blank(asset_id) is null
                   && Blank(record_type) is null && Blank(event_name) is null) {
            (cloudEventId, jsonBody) = TriggerCloudEvent.BuildForOnDemand(appConfig, tenant, trigger, now);
        } else {
            var delivery = new InboxDelivery(
                DedupeKey: "manual:" + now.ToUnixTimeMilliseconds(),
                DeliveryId: null,
                Event: cleanEvent ?? trigger.Events?.FirstOrDefault() ?? "alert.failure",
                RecordType: effectiveRecordType,
                RecordId: record_id,
                AssetId: cleanAssetId,
                Severity: null,
                AlertType: null,
                Timestamp: now);
            (cloudEventId, jsonBody) = TriggerCloudEvent.BuildForEvent(appConfig, tenant, trigger, delivery, now, manual: true);
        }

        using var previewDoc = JsonDocument.Parse(jsonBody);
        var cloudeventPreview = previewDoc.RootElement.Clone();

        if (dry_run) {
            string? timestampPreview = null;
            string? signaturePreview = null;
            if (trigger.SigningSecretEnv is { } secretEnv && SecretEnv.Get(secretEnv) is { Length: > 0 } secret) {
                (timestampPreview, signaturePreview) = TriggerCloudEvent.Sign(secret, jsonBody, now);
            }
            return JsonSerializer.Serialize(new {
                dry_run = true,
                trigger = trigger.Name,
                target_host = trigger.TargetUrl.GetLeftPart(UriPartial.Authority),
                cloud_event_id = cloudEventId,
                signed = signaturePreview is not null,
                signature_header = signaturePreview is not null ? TriggerCloudEvent.SignatureHeader : null,
                timestamp = timestampPreview,
                cloudevent = cloudeventPreview
            }, EventJsonOptions);
        }

        if (clientFactory is not null && await RecordRefusalAsync(clientFactory, httpContextAccessor, cleanAssetId, record_id, cancellationToken)
                .ConfigureAwait(false) is { } hidden) {
            throw new ToolInputException(hidden);
        }

        var outcome = await McpInteractions.TryConfirmAsync(server, $"Fire ConnectSecure MCP trigger '{trigger.Name}' to {trigger.TargetUrl.Authority}?",
            cancellationToken).ConfigureAwait(false);
        if (outcome == ElicitationOutcome.Declined
            || (outcome == ElicitationOutcome.Unsupported && policy?.Options.RequireHumanConfirmation == true)) {
            return JsonSerializer.Serialize(new {
                dry_run = true,
                trigger = trigger.Name,
                next_step = outcome == ElicitationOutcome.Declined ? "The user declined. Nothing was sent." : NoHumanConfirmation
            }, EventJsonOptions);
        }
        var caller = httpContextAccessor?.HttpContext?.Items[McpAuthenticationService.McpSessionIdContextKey] as string ?? "stdio";
        if (limiter is not null && !limiter.TryAcquire(trigger.Name, caller)) {
            throw new ToolInputException(
                $"trigger '{trigger.Name}' has been fired by hand too often in the last minute; wait and try again");
        }

        var deliveryResult = await dispatcher.DeliverAsync(new TriggerDispatchJob(trigger, cloudEventId, jsonBody), cancellationToken)
            .ConfigureAwait(false);

        return JsonSerializer.Serialize(new {
            dry_run = false,
            trigger = trigger.Name,
            cloud_event_id = cloudEventId,
            delivered = deliveryResult.Delivered,
            status_code = deliveryResult.StatusCode,
            attempts = deliveryResult.Attempts,
            error = deliveryResult.Error,
            cloudevent = cloudeventPreview
        }, EventJsonOptions);
    }

    private static string[]? Sorted(IReadOnlySet<string>? values) =>
        values?.OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToArray();

    /// <summary>Why the caller may not fire for this asset (they can't see it in ConnectSecure), or null.</summary>
    private static async Task<string?> RecordRefusalAsync(ConnectSecureClientFactory clientFactory, IHttpContextAccessor? httpContextAccessor,
        string? assetId, long? recordId, CancellationToken cancellationToken) {
        if (assetId is null && recordId is null) {
            return null;
        }
        if (await VisibleAssetsAsync(clientFactory, httpContextAccessor, [assetId], cancellationToken).ConfigureAwait(false) is not { } visible) {
            return "sign in to ConnectSecure before firing a trigger for an asset or alert";
        }
        return assetId is null || visible.Contains(assetId) ? null : $"asset {assetId} isn't one you can see in ConnectSecure";
    }
}
