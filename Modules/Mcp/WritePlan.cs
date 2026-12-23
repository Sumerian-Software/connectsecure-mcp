using ConnectSecureMcp.Modules.ConnectSecure.Services;

namespace ConnectSecureMcp.Modules.Mcp;

/// <summary>
/// A validated ConnectSecure write: what it calls, a summary a person can approve, and the body to send.
/// </summary>
internal sealed record WritePlan(string Method, string Path, string? AssetId, string Summary) {
    public object? Body { get; init; }

    /// <summary>Set by scans, so the preview can name the agent's computer.</summary>
    public (long Id, long CompanyId)? Agent { get; init; }

    /// <summary>Set by application patches, so the preview can warn when the fix is to uninstall the product.</summary>
    public (string Product, long CompanyId)? ApplicationPatch { get; init; }

    /// <summary>Set by writes whose body needs a value read from ConnectSecure first.</summary>
    public Func<ConnectSecureClient, CancellationToken, Task<object>>? PrepareBody { get; init; }

    /// <summary>Names the target when it isn't an asset or agent; appended to the summary.</summary>
    public Func<ConnectSecureClient, CancellationToken, Task<string>>? DescribeTarget { get; init; }

    /// <summary>Reads the record again after the write, so the result shows what ConnectSecure stored.</summary>
    public Func<ConnectSecureClient, CancellationToken, Task<System.Text.Json.Nodes.JsonNode?>>? ReadBack { get; init; }

    public required string CacheArea { get; init; }
}
