using Microsoft.AspNetCore.DataProtection;
using StackExchange.Redis;
using ConnectSecureMcp.Modules.Common.Models;

namespace ConnectSecureMcp.Modules.Authentication.Services;

internal static class TokenStoreRegistration {
    public static IServiceCollection AddTokenStore(this IServiceCollection services) {
        services.AddSingleton<ITokenStore>(CreateStore);
        return services;
    }

    private static ITokenStore CreateStore(IServiceProvider sp) {
        var appConfig = sp.GetRequiredService<AppConfig>();
        var backend = appConfig.ConnectSecure.TokenStoreBackend;

        if (string.Equals(backend, "redis", StringComparison.OrdinalIgnoreCase)) {
            if (string.IsNullOrWhiteSpace(appConfig.ConnectSecure.RedisConnection)) {
                throw new InvalidOperationException(
                    "CS_TOKEN_STORE_BACKEND=redis requires CS_REDIS_CONNECTION.");
            }
            var redis = sp.GetRequiredService<IConnectionMultiplexer>();
            return new RedisTokenStore(
                redis,
                sp.GetRequiredService<IDataProtectionProvider>(),
                sp.GetRequiredService<ILogger<RedisTokenStore>>(),
                sp.GetService<TimeProvider>());
        }

        if (!string.Equals(backend, "file", StringComparison.OrdinalIgnoreCase)) {
            throw new InvalidOperationException(
                $"Unknown CS_TOKEN_STORE_BACKEND '{backend}'. Supported values: file, redis.");
        }

        return new FileTokenStore(
            appConfig,
            sp.GetRequiredService<IDataProtectionProvider>(),
            sp.GetRequiredService<ILogger<FileTokenStore>>(),
            sp.GetService<TimeProvider>());
    }

    /// <summary>
    /// Registers <see cref="IConnectionMultiplexer"/> only for the redis backend.
    /// Optional consumers (e.g. <c>ConnectSecureTokenRefresher</c>) resolve it with
    /// <c>GetService</c>, so on the file backend it must be absent rather than
    /// registered with a throwing factory — <c>GetService</c> still invokes the factory.
    /// </summary>
    internal static void AddRedisConnectionIfNeeded(this IServiceCollection services, IConfiguration configuration) {
        var backend = configuration["CS_TOKEN_STORE_BACKEND"] ?? "file";
        var tokenStoreUsesRedis = string.Equals(backend, "redis", StringComparison.OrdinalIgnoreCase);
        var cacheUsesRedis = string.Equals(configuration["CS_CACHE"]?.Trim(), "redis", StringComparison.OrdinalIgnoreCase);
        if (!tokenStoreUsesRedis && !cacheUsesRedis) {
            return;
        }

        services.AddSingleton<IConnectionMultiplexer>(sp => {
            var appConfig = sp.GetRequiredService<AppConfig>();
            if (string.IsNullOrWhiteSpace(appConfig.ConnectSecure.RedisConnection)) {
                throw new InvalidOperationException(tokenStoreUsesRedis
                    ? "CS_TOKEN_STORE_BACKEND=redis requires CS_REDIS_CONNECTION."
                    : "CS_CACHE=redis requires CS_REDIS_CONNECTION.");
            }
            return ConnectionMultiplexer.Connect(appConfig.ConnectSecure.RedisConnection);
        });
    }
}
