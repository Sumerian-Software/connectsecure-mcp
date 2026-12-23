namespace ConnectSecureMcp.Modules.Common.Models;

/// <summary>The organisation's time zone from CS_TIMEZONE (IANA id); UTC when unset.</summary>
internal static class OrgTimeZone {
    internal const string EnvName = "CS_TIMEZONE";

    internal static TimeZoneInfo? Configured {
        get {
            var id = AppSettings.Get(EnvName);
            if (string.IsNullOrWhiteSpace(id)) {
                return null;
            }
            return TimeZoneInfo.TryFindSystemTimeZoneById(id.Trim(), out var zone) ? zone : null;
        }
    }

    // ConnectSecure's utcoffset is minutes behind UTC (UTC-8 = 480).
    internal static int UtcOffsetMinutes(DateTimeOffset at) =>
        Configured is { } zone ? (int)-zone.GetUtcOffset(at).TotalMinutes : 0;
}
