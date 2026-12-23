using System.Globalization;
using ModelContextProtocol.Protocol;

namespace ConnectSecureMcp.Modules.ConnectSecure.Caching;

/// <summary>Collects one tool call's cache hits so its result can say it holds cached data.</summary>
internal sealed class ConnectSecureCacheObservation : IDisposable {
    internal const string ClearCacheToolName = "cs_clear_cache";

    private static readonly AsyncLocal<ConnectSecureCacheObservation?> CurrentScope = new();

    private readonly ConnectSecureCacheObservation? _previous;
    private readonly Lock _gate = new();
    private DateTimeOffset? _oldestHit;

    private ConnectSecureCacheObservation(ConnectSecureCacheObservation? previous) {
        _previous = previous;
    }

    public DateTimeOffset? OldestHit {
        get {
            lock (_gate) {
                return _oldestHit;
            }
        }
    }

    public static ConnectSecureCacheObservation Begin() {
        var observation = new ConnectSecureCacheObservation(CurrentScope.Value);
        CurrentScope.Value = observation;
        return observation;
    }

    internal static void RecordHit(DateTimeOffset cachedAt) {
        var observation = CurrentScope.Value;
        if (observation is null) {
            return;
        }
        lock (observation._gate) {
            if (observation._oldestHit is null || cachedAt < observation._oldestHit) {
                observation._oldestHit = cachedAt;
            }
        }
    }

    public void Dispose() => CurrentScope.Value = _previous;

    internal static string Notice(DateTimeOffset cachedAt, DateTimeOffset now) {
        var age = Math.Max(0, (long)(now - cachedAt).TotalSeconds);
        return string.Create(CultureInfo.InvariantCulture,
            $"[cache] Served from cache: cached_at={cachedAt.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ} (age {age}s). " +
            $"For fresh data, call {ClearCacheToolName} and repeat the request.");
    }

    internal static void AppendNotice(CallToolResult result, DateTimeOffset? cachedAt, DateTimeOffset now) {
        if (cachedAt is null || result.IsError == true) {
            return;
        }
        var notice = Notice(cachedAt.Value, now);
        if (result.Content.LastOrDefault() is TextContentBlock text) {
            text.Text += "\n\n" + notice;
        } else {
            result.Content.Add(new TextContentBlock { Text = notice });
        }
    }
}
