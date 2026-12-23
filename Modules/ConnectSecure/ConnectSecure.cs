using ConnectSecureMcp.Modules.Authentication.Services;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Proposals;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;
using ConnectSecureMcp.Modules.ConnectSecure.Catalog;
using ConnectSecureMcp.Modules.ConnectSecure.Events;
using ConnectSecureMcp.Modules.ConnectSecure.RawApi;
using ConnectSecureMcp.Modules.ConnectSecure.Services;
using ConnectSecureMcp.Modules.ConnectSecure.SignIn;

namespace ConnectSecureMcp.Modules.ConnectSecure;

/// <summary>
/// ConnectSecure module registration — sign-in, API client, read cache, event inbox and API catalog.
/// </summary>
internal sealed class ConnectSecureModuleRegistrar : IModuleRegistrar {
    public int Priority => 3;

    public void Register(IServiceCollection services, IConfiguration configuration) {
        services.AddSingleton(sp => sp.GetRequiredService<AppConfig>().ConnectSecure);

        services.AddHttpClient(ConnectSecureClientFactory.HttpClientName, c => {
            c.Timeout = Timeout.InfiniteTimeSpan;
            c.MaxResponseContentBufferSize = 32 * 1024 * 1024;
        }).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
        services.AddHttpClient(ConnectSecureSignIn.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(30))
            .ConfigurePrimaryHttpMessageHandler(ConnectSecureSignIn.CreateHandler);
        services.AddSingleton(sp => new ConnectSecureSignIn(
            sp.GetRequiredService<ConnectSecureSettings>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ILogger<ConnectSecureSignIn>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton(sp => new ConnectSecureSessionRefresher(
            sp.GetRequiredService<ConnectSecureSignIn>(),
            sp.GetRequiredService<ITokenStore>(),
            sp.GetService<TimeProvider>() ?? TimeProvider.System));

        var cacheOptions = ConnectSecureCacheOptions.FromConfiguration(configuration);
        services.AddSingleton(cacheOptions);
        services.AddSingleton(sp => new ConnectSecureReadCache(
            cacheOptions,
            sp.GetRequiredService<ILoggerFactory>(),
            cacheOptions.IsEnabled && cacheOptions.Mode == ConnectSecureCacheMode.Redis
                ? sp.GetRequiredService<StackExchange.Redis.IConnectionMultiplexer>()
                : null,
            sp.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(),
            sp.GetService<TimeProvider>()));
        AddEventInbox(services, configuration);
        AddProposals(services, configuration);
        services.AddScoped(sp => new ConnectSecureClientFactory(
            sp.GetRequiredService<ConnectSecureSettings>(),
            sp.GetRequiredService<McpAuthenticationService>(),
            sp.GetRequiredService<ITokenStore>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ILoggerFactory>(),
            sp.GetRequiredService<ConnectSecureSignIn>(),
            sp.GetRequiredService<ConnectSecureSessionRefresher>(),
            sp.GetRequiredService<ConnectSecureReadCache>()));
        AddApiCatalog(services);
        AddRawApi(services, configuration);
    }

    private static void AddRawApi(IServiceCollection services, IConfiguration configuration) {
        var policyOptions = ApiPolicyOptions.FromConfiguration(configuration);
        services.AddSingleton(sp => new ApiPolicy(policyOptions, sp.GetRequiredService<ApiCatalogService>()));
        services.AddSingleton<IApiConfirmationReplayStore>(sp =>
            sp.GetService<StackExchange.Redis.IConnectionMultiplexer>() is { } redis
                ? new RedisApiConfirmationReplayStore(redis, sp.GetService<TimeProvider>() ?? TimeProvider.System)
                : new MemoryApiConfirmationReplayStore(sp.GetService<TimeProvider>() ?? TimeProvider.System));
        services.AddSingleton(sp => new ApiConfirmationTokens(
            sp.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(),
            sp.GetRequiredService<IApiConfirmationReplayStore>(),
            sp.GetService<TimeProvider>() ?? TimeProvider.System));
        services.AddSingleton<IApiWriteConfirmer>(sp => new TokenApiWriteConfirmer(sp.GetRequiredService<ApiConfirmationTokens>()));
        services.AddSingleton(sp => new ApiRawAccess(
            sp.GetRequiredService<ApiCatalogService>(),
            sp.GetRequiredService<ApiCatalogOverlay>(),
            sp.GetRequiredService<ApiPolicy>(),
            sp.GetRequiredService<IApiWriteConfirmer>(),
            sp.GetRequiredService<ILogger<ApiRawAccess>>()));
    }

    private static void AddEventInbox(IServiceCollection services, IConfiguration configuration) {
        var options = EventInboxOptions.FromConfiguration(configuration);
        services.AddSingleton(options);
        services.AddSingleton<EventInboxMetrics>();
        services.AddSingleton<IEventInbox>(sp =>
            sp.GetService<StackExchange.Redis.IConnectionMultiplexer>() is { } redis
                ? new RedisEventInbox(redis, options, sp.GetService<TimeProvider>() ?? TimeProvider.System)
                : new MemoryEventInbox(options, sp.GetService<TimeProvider>() ?? TimeProvider.System));
    }

    private static void AddProposals(IServiceCollection services, IConfiguration configuration) {
        var options = ProposalOptions.FromConfiguration(configuration);
        services.AddSingleton(options);
        services.AddSingleton<IProposalStore>(sp =>
            sp.GetService<StackExchange.Redis.IConnectionMultiplexer>() is { } redis
                ? new RedisProposalStore(redis, options, sp.GetService<TimeProvider>() ?? TimeProvider.System)
                : new MemoryProposalStore(options, sp.GetService<TimeProvider>() ?? TimeProvider.System));
    }

    private static void AddApiCatalog(IServiceCollection services) {
        services.AddSingleton(_ => ApiCatalogOptions.FromEnvironment());
        services.AddSingleton(_ => ApiCatalogOverlay.LoadEmbedded());
        services.AddSingleton<ApiCatalogService>();
        services.AddSingleton(sp => new ApiCatalogLoader(
            sp.GetRequiredService<ApiCatalogService>(),
            sp.GetRequiredService<ApiCatalogOverlay>(),
            sp.GetRequiredService<AppConfig>().ConnectSecure.Url,
            sp.GetRequiredService<ApiCatalogOptions>(),
            sp.GetRequiredService<ILogger<ApiCatalogLoader>>(),
            sp.GetService<TimeProvider>()));
        services.AddHostedService(sp => new ApiCatalogHostedService(
            sp.GetRequiredService<ApiCatalogLoader>(),
            sp.GetRequiredService<ApiCatalogService>(),
            sp.GetRequiredService<ApiCatalogOptions>()));
    }
}
