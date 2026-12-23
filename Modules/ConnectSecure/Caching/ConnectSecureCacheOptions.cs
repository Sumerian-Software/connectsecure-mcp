using System.Globalization;
using ConnectSecureMcp.Modules.ConnectSecure.Endpoints;

namespace ConnectSecureMcp.Modules.ConnectSecure.Caching;

internal enum ConnectSecureCacheMode {
    Off,
    Memory,
    Redis
}

internal enum ConnectSecureCacheTier {
    Reference,
    Entity,
    List,
    Sql
}

internal sealed class ConnectSecureCacheOptions {
    internal const string ModeEnv = "CS_CACHE";
    internal const string TiersEnv = "CS_CACHE_TIERS";
    internal const string MaxEntryBytesEnv = "CS_CACHE_MAX_ENTRY_BYTES";
    internal const string MemoryLimitMbEnv = "CS_CACHE_MEMORY_LIMIT_MB";
    internal const string WebhookTtlEnv = "CS_CACHE_WEBHOOK_TTL_SECONDS";
    private const int DefaultWebhookTtlSeconds = 900;

    private static readonly Dictionary<ConnectSecureCacheTier, int> DefaultTtlSeconds = new() {
        [ConnectSecureCacheTier.Reference] = 900,
        [ConnectSecureCacheTier.Entity] = 60,
        [ConnectSecureCacheTier.List] = 30,
        [ConnectSecureCacheTier.Sql] = 60
    };

    public ConnectSecureCacheMode Mode { get; init; } = ConnectSecureCacheMode.Memory;
    public IReadOnlySet<ConnectSecureCacheTier> Tiers { get; init; } = new HashSet<ConnectSecureCacheTier> { ConnectSecureCacheTier.Reference, ConnectSecureCacheTier.List };
    public IReadOnlyDictionary<ConnectSecureCacheTier, TimeSpan> Ttls { get; init; } =
        DefaultTtlSeconds.ToDictionary(kv => kv.Key, kv => TimeSpan.FromSeconds(kv.Value));
    public long MaxEntryBytes { get; init; } = 4L * 1024 * 1024;
    public long MemoryLimitBytes { get; init; } = 256L * 1024 * 1024;
    public bool WebhookEnabled { get; init; }
    public TimeSpan WebhookTtl { get; init; } = TimeSpan.FromSeconds(DefaultWebhookTtlSeconds);

    public bool CachesWebhookCoveredReads => Mode != ConnectSecureCacheMode.Off && WebhookEnabled && WebhookTtl > TimeSpan.Zero;

    public bool IsEnabled => Mode != ConnectSecureCacheMode.Off && (Tiers.Count > 0 || CachesWebhookCoveredReads);

    /// <summary>How long a read is cached, or null when it isn't.</summary>
    internal TimeSpan? EntryTtl(ConnectSecureCacheTier tier, bool webhookCovered) {
        if (webhookCovered && CachesWebhookCoveredReads) {
            // Each delivery reaches one replica, whose in-process eviction the others never see, so
            // memory mode keeps tier TTLs to bound cross-replica staleness.
            var ttl = Mode == ConnectSecureCacheMode.Redis ? WebhookTtl : Ttls[tier];
            return ttl > TimeSpan.Zero ? ttl : null;
        }
        return Mode != ConnectSecureCacheMode.Off && Tiers.Contains(tier) ? Ttls[tier] : null;
    }

    public static ConnectSecureCacheOptions Off { get; } = new() { Mode = ConnectSecureCacheMode.Off };

    internal static string TtlEnv(ConnectSecureCacheTier tier) =>
        $"CS_CACHE_{tier.ToString().ToUpperInvariant()}_TTL_SECONDS";

    public static ConnectSecureCacheOptions FromConfiguration(IConfiguration configuration) {
        ArgumentNullException.ThrowIfNull(configuration);

        var mode = (configuration[ModeEnv] ?? "memory").Trim().ToLowerInvariant() switch {
            "off" => ConnectSecureCacheMode.Off,
            "memory" or "" => ConnectSecureCacheMode.Memory,
            "redis" => ConnectSecureCacheMode.Redis,
            var other => throw new InvalidOperationException(
                $"Unknown {ModeEnv} '{other}'. Supported values: off, memory, redis.")
        };

        var ttls = new Dictionary<ConnectSecureCacheTier, TimeSpan>();
        foreach (var (tier, fallback) in DefaultTtlSeconds) {
            ttls[tier] = TimeSpan.FromSeconds(ReadInt(configuration, TtlEnv(tier), fallback, min: 0));
        }

        var tiers = new HashSet<ConnectSecureCacheTier>();
        foreach (var name in (configuration[TiersEnv] ?? "reference,list")
                     .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) {
            if (string.Equals(name, "none", StringComparison.OrdinalIgnoreCase)) {
                continue;
            }
            if (!Enum.TryParse<ConnectSecureCacheTier>(name, ignoreCase: true, out var tier) || int.TryParse(name, out _)) {
                throw new InvalidOperationException(
                    $"Unknown tier '{name}' in {TiersEnv}. Supported values: reference, entity, list, sql, none.");
            }
            if (ttls[tier] > TimeSpan.Zero) {
                tiers.Add(tier);
            }
        }

        return new ConnectSecureCacheOptions {
            Mode = mode,
            Tiers = tiers,
            Ttls = ttls,
            MaxEntryBytes = ReadInt(configuration, MaxEntryBytesEnv, 4 * 1024 * 1024, min: 1),
            MemoryLimitBytes = ReadInt(configuration, MemoryLimitMbEnv, 256, min: 1) * 1024L * 1024L,
            WebhookEnabled = ConnectSecureWebhookEndpoint.IsEnabled,
            WebhookTtl = TimeSpan.FromSeconds(ReadInt(configuration, WebhookTtlEnv, DefaultWebhookTtlSeconds, min: 0))
        };
    }

    private static int ReadInt(IConfiguration configuration, string name, int fallback, int min) {
        var raw = configuration[name];
        if (string.IsNullOrWhiteSpace(raw)) {
            return fallback;
        }
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) || value < min) {
            throw new InvalidOperationException($"{name} must be an integer >= {min}.");
        }
        return value;
    }
}
