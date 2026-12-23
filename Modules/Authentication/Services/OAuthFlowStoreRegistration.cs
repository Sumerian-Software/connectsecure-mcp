using Microsoft.AspNetCore.DataProtection;
using StackExchange.Redis;
using ConnectSecureMcp.Modules.Common.Models;

namespace ConnectSecureMcp.Modules.Authentication.Services;

internal static class OAuthFlowStoreRegistration {
    public static IServiceCollection AddOAuthFlowStore(this IServiceCollection services) {
        services.AddSingleton<IOAuthFlowStore>(CreateStore);
        return services;
    }

    private static IOAuthFlowStore CreateStore(IServiceProvider sp) {
        var appConfig = sp.GetRequiredService<AppConfig>();
        var backend = appConfig.ConnectSecure.TokenStoreBackend;

        if (string.Equals(backend, "redis", StringComparison.OrdinalIgnoreCase)) {
            if (string.IsNullOrWhiteSpace(appConfig.ConnectSecure.RedisConnection)) {
                throw new InvalidOperationException(
                    "CS_TOKEN_STORE_BACKEND=redis requires CS_REDIS_CONNECTION.");
            }
            var redis = sp.GetService<IConnectionMultiplexer>()
                ?? ConnectionMultiplexer.Connect(appConfig.ConnectSecure.RedisConnection);
            return new RedisOAuthFlowStore(
                redis,
                sp.GetRequiredService<IDataProtectionProvider>(),
                sp.GetRequiredService<ILogger<RedisOAuthFlowStore>>());
        }

        // File backend: persist + watcher for best-effort cross-pod reads.
        return new FileOAuthFlowStore(
            appConfig,
            sp.GetRequiredService<IDataProtectionProvider>(),
            sp.GetRequiredService<ILogger<FileOAuthFlowStore>>());
    }
}
