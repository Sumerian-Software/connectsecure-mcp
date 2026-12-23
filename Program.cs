using ConnectSecureMcp.Modules.Channel;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Hosting;

if (args.Contains(ChannelHost.Flag)) {
    return await ChannelHost.RunAsync().ConfigureAwait(false);
}

var appConfig = AppConfig.LoadFromEnvironment();
var startedAt = DateTime.UtcNow;
var logFormat = (AppSettings.Get("LOG_FORMAT") ?? "text").ToLowerInvariant();

return args.Contains("--http")
    ? await HttpHost.RunAsync(args, appConfig, startedAt, logFormat).ConfigureAwait(false)
    : await StdioHost.RunAsync(args, appConfig, startedAt, logFormat).ConfigureAwait(false);
