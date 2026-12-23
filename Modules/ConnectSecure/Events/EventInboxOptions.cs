using System.Globalization;
using ConnectSecureMcp.Modules.Mcp;
using ConnectSecureMcp.Modules.ConnectSecure.Endpoints;

namespace ConnectSecureMcp.Modules.ConnectSecure.Events;

internal sealed class EventInboxOptions {
    internal const string RetentionHoursEnv = "CS_EVENTS_RETENTION_HOURS";
    internal const string MaxEnv = "CS_EVENTS_MAX";
    internal const string ClaimTimeoutMinutesEnv = "CS_EVENTS_CLAIM_TIMEOUT_MINUTES";
    internal const int NoteMaxLength = 500;

    // ConnectSecure retries a failed delivery about every 3 seconds; a day covers any retry run.
    internal static readonly TimeSpan DedupeWindow = TimeSpan.FromHours(24);

    public TimeSpan Retention { get; init; } = TimeSpan.FromHours(168);
    public int MaxEntries { get; init; } = 10_000;
    public TimeSpan ClaimTimeout { get; init; } = TimeSpan.FromMinutes(30);

    /// <summary>Whether ConnectSecure can deliver webhooks here: HTTP mode with the receiver's secret set.</summary>
    internal static bool ReceiverConfigured => McpRuntime.HostMode == McpHostMode.Http && ConnectSecureWebhookEndpoint.IsEnabled;

    public static EventInboxOptions FromConfiguration(IConfiguration configuration) {
        ArgumentNullException.ThrowIfNull(configuration);
        return new EventInboxOptions {
            Retention = TimeSpan.FromHours(ReadInt(configuration, RetentionHoursEnv, 168, 1, 24 * 366)),
            MaxEntries = ReadInt(configuration, MaxEnv, 10_000, 1, 1_000_000),
            ClaimTimeout = TimeSpan.FromMinutes(ReadInt(configuration, ClaimTimeoutMinutesEnv, 30, 1, 7 * 24 * 60))
        };
    }

    private static int ReadInt(IConfiguration configuration, string name, int fallback, int min, int max) {
        var raw = configuration[name];
        if (string.IsNullOrWhiteSpace(raw)) {
            return fallback;
        }
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) || value < min || value > max) {
            throw new InvalidOperationException($"{name} must be an integer from {min} to {max}.");
        }
        return value;
    }
}
