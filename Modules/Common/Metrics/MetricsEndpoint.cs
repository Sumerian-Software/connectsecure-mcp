using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Events;
using ConnectSecureMcp.Modules.Triggers;
using ConnectSecureMcp.Modules.Common.Models;

namespace ConnectSecureMcp.Modules.Common.Metrics;

/// <summary>
/// Gated Prometheus-style metrics endpoint. Enable with MCP_METRICS_ENABLED=1.
/// Requires a bearer matching MCP_METRICS_TOKEN.
/// </summary>
internal static class MetricsEndpoint {
    public static void MapMetrics(this WebApplication app, DateTime startedAt) {
        if (!string.Equals(AppSettings.Get("MCP_METRICS_ENABLED"), "1", StringComparison.Ordinal)) {
            return;
        }
        if (string.IsNullOrWhiteSpace(AppSettings.Get("MCP_METRICS_TOKEN"))) {
            app.Logger.LogWarning("MCP_METRICS_ENABLED=1 without MCP_METRICS_TOKEN: /metrics is not mapped");
            return;
        }

        app.MapGet("/metrics", async (
            ITokenStore tokens,
            IOAuthFlowStore oauth,
            ClientRegistrationStore clients,
            ConnectSecureReadCache readCache,
            EventInboxMetrics events,
            TriggerMetrics triggers,
            TriggerOptions triggerOptions,
            HttpContext http) => {
                if (!IsAuthorized(http)) {
                    return Results.Unauthorized();
                }

                var uptime = (long)(DateTime.UtcNow - startedAt).TotalSeconds;
                var sb = new StringBuilder(512);
                AppendGauge(sb, "cs_mcp_uptime_seconds", uptime);
                AppendGauge(sb, "cs_mcp_sessions_total", await tokens.GetSessionCountAsync(http.RequestAborted).ConfigureAwait(false));
                AppendGauge(sb, "cs_mcp_sessions_active", await tokens.GetActiveSessionCountAsync(http.RequestAborted).ConfigureAwait(false));
                AppendGauge(sb, "cs_mcp_oauth_pending", oauth.PendingCount);
                AppendGauge(sb, "cs_mcp_oauth_completed", oauth.CompletedCount);
                AppendGauge(sb, "cs_mcp_dcr_clients", clients.Count);
                if (readCache.IsActive) {
                    AppendCacheCounters(sb, readCache.Metrics);
                }
                AppendEventCounters(sb, events);
                if (triggerOptions.Enabled) {
                    AppendTriggerCounters(sb, triggers);
                }
                return Results.Text(sb.ToString(), "text/plain; version=0.0.4; charset=utf-8");
            });
    }

    internal static bool IsAuthorized(HttpContext http) {
        var required = AppSettings.Get("MCP_METRICS_TOKEN");
        if (string.IsNullOrWhiteSpace(required)) {
            return false;
        }
        var auth = http.Request.Headers.Authorization.ToString();
        return auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            && CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(auth["Bearer ".Length..])),
                SHA256.HashData(Encoding.UTF8.GetBytes(required)));
    }

    internal static void AppendCacheCounters(StringBuilder sb, ConnectSecureCacheMetrics metrics) {
        var tiers = Enum.GetValues<ConnectSecureCacheTier>();
        AppendLabelledCounter(sb, "cs_mcp_cache_hits_total", tiers.Select(t => (TierLabel(t), metrics.Hits(t))));
        AppendLabelledCounter(sb, "cs_mcp_cache_misses_total", tiers.Select(t => (TierLabel(t), metrics.Misses(t))));
        AppendCounter(sb, "cs_mcp_cache_evictions_total", metrics.Evictions);
        AppendLabelledCounter(sb, "cs_mcp_cache_invalidations_total", Enum.GetValues<ConnectSecureEvictionScope>()
            .Select(s => ("scope=\"" + s.ToString().ToLowerInvariant() + "\"", metrics.Invalidations(s))));
        AppendCounter(sb, "cs_mcp_cache_oversize_total", metrics.Oversize);
        AppendCounter(sb, "cs_mcp_cache_bypassed_total", metrics.Bypassed);
    }

    internal static void AppendEventCounters(StringBuilder sb, EventInboxMetrics metrics) {
        AppendCounter(sb, "cs_mcp_events_received_total", metrics.Received);
        AppendCounter(sb, "cs_mcp_events_deduped_total", metrics.Deduped);
        AppendCounter(sb, "cs_mcp_events_trimmed_total", metrics.Trimmed);
        AppendCounter(sb, "cs_mcp_events_append_failures_total", metrics.Failed);
    }

    internal static void AppendTriggerCounters(StringBuilder sb, TriggerMetrics metrics) {
        foreach (var (name, value) in metrics.Counters()) {
            AppendCounter(sb, name, value);
        }
    }

    private static string TierLabel(ConnectSecureCacheTier tier) => "tier=\"" + tier.ToString().ToLowerInvariant() + "\"";

    private static void AppendCounter(StringBuilder sb, string name, long value) {
        sb.Append("# TYPE ").Append(name).AppendLine(" counter");
        sb.Append(name).Append(' ').Append(value.ToString(CultureInfo.InvariantCulture)).AppendLine();
    }

    private static void AppendLabelledCounter(StringBuilder sb, string name, IEnumerable<(string Labels, long Value)> series) {
        sb.Append("# TYPE ").Append(name).AppendLine(" counter");
        foreach (var (labels, value) in series) {
            sb.Append(name).Append('{').Append(labels).Append("} ")
                .Append(value.ToString(CultureInfo.InvariantCulture)).AppendLine();
        }
    }

    private static void AppendGauge(StringBuilder sb, string name, long value) {
        sb.Append("# TYPE ").Append(name).AppendLine(" gauge");
        sb.Append(name).Append(' ').Append(value.ToString(CultureInfo.InvariantCulture)).AppendLine();
    }
}
