using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using ConnectSecureMcp.Modules.Common;
using ConnectSecureMcp.Modules.Common.Models;
using ConnectSecureMcp.Modules.Common.Security;
using ConnectSecureMcp.Modules.Mcp;
using ConnectSecureMcp.Modules.ConnectSecure.Caching;

namespace ConnectSecureMcp.Modules.ConnectSecure.Services;

internal sealed record ConnectSecureRawResponse(int Status, byte[] Body, string? ContentType);

/// <summary>
/// ConnectSecure REST client bound to one session's credential (a user's ID token, or the token an API key was exchanged for).
/// </summary>
public class ConnectSecureClient {
    internal static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(McpToolLimits.ConnectSecureRequestTimeoutSeconds);

    private readonly ConnectSecureSettings _settings;
    private readonly HttpClient _httpClient;
    private readonly string _credential;
    private readonly string? _sessionId;
    private readonly ILogger<ConnectSecureClient>? _logger;
    private readonly ConnectSecureReadCache? _readCache;
    private readonly Func<Task<bool>>? _onRejected;

    internal ConnectSecureClient(
        ConnectSecureSettings settings,
        HttpClient httpClient,
        string credential,
        string? sessionId = null,
        ILogger<ConnectSecureClient>? logger = null,
        ConnectSecureReadCache? readCache = null,
        Func<Task<bool>>? onRejected = null) {
        _settings = settings;
        _httpClient = httpClient;
        _credential = credential;
        _sessionId = sessionId;
        _logger = logger;
        _readCache = readCache;
        _onRejected = onRejected;
    }

    private string CacheTenant => ConnectSecureReadCache.TenantKey(_settings);

    internal string? SessionId => _sessionId;

    internal bool UsesApiKey => ConnectSecureCredential.IsService(_credential);

    internal Task<T> GetCachedAsync<T>(
        ConnectSecureCacheTier tier, string endpoint, Dictionary<string, string>? queryParams,
        IReadOnlyCollection<string>? tags, CancellationToken cancellationToken) =>
        CachedAsync(tier, "GET " + endpoint, ConnectSecureReadCache.CanonicalQuery(queryParams), tags,
            ct => GetAsync<T>(endpoint, queryParams, ct), cancellationToken);

    internal Task<T> CachedAsync<T>(
        ConnectSecureCacheTier tier, string operation, string keyMaterial, IReadOnlyCollection<string>? tags,
        Func<CancellationToken, Task<T>> fetch, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(fetch);
        return _readCache is null
            ? fetch(cancellationToken)
            : _readCache.GetOrFetchAsync(CacheTenant, _sessionId, tier, operation, keyMaterial, tags ?? [], fetch, cancellationToken);
    }

    internal Task InvalidateCacheAsync(IEnumerable<string> tags, CancellationToken cancellationToken) =>
        _readCache?.InvalidateAsync(CacheTenant, tags, cancellationToken) ?? Task.CompletedTask;

    internal Task InvalidateCacheAfterUntypedWriteAsync(CancellationToken cancellationToken) =>
        _readCache?.InvalidateAfterUntypedWriteAsync(CacheTenant, _sessionId, cancellationToken) ?? Task.CompletedTask;

    internal Task<bool> ClearSessionCacheAsync(CancellationToken cancellationToken) =>
        _readCache?.ClearSessionAsync(CacheTenant, _sessionId, cancellationToken) ?? Task.FromResult(false);

    public async Task<T> GetAsync<T>(string endpoint, Dictionary<string, string>? queryParams = null, CancellationToken cancellationToken = default) {
        var bytes = await SendAsync(HttpMethod.Get, endpoint, queryParams, null, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(bytes);
    }

    public async Task<T> PostAsync<T>(
        string endpoint, object? body, Dictionary<string, string>? queryParams = null, CancellationToken cancellationToken = default) {
        var bytes = await SendAsync(HttpMethod.Post, endpoint, queryParams, body ?? new { }, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(bytes);
    }

    public async Task<T> PutAsync<T>(
        string endpoint, object? body, Dictionary<string, string>? queryParams = null, CancellationToken cancellationToken = default) {
        var bytes = await SendAsync(HttpMethod.Put, endpoint, queryParams, body ?? new { }, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(bytes);
    }

    public async Task<T> PatchAsync<T>(
        string endpoint, object? body, Dictionary<string, string>? queryParams = null, CancellationToken cancellationToken = default) {
        var bytes = await SendAsync(HttpMethod.Patch, endpoint, queryParams, body ?? new { }, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(bytes);
    }

    public async Task<T> DeleteAsync<T>(
        string endpoint, object? body = null, Dictionary<string, string>? queryParams = null, CancellationToken cancellationToken = default) {
        var bytes = await SendAsync(HttpMethod.Delete, endpoint, queryParams, body, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(bytes);
    }

    /// <summary>Sends a request and returns the status and body without throwing on 4xx/5xx (401 still ends the session).</summary>
    internal async Task<ConnectSecureRawResponse> SendRawAsync(
        HttpMethod method, string endpoint, Dictionary<string, string>? queryParams, object? body, CancellationToken cancellationToken) {
        using var request = BuildRequest(method, endpoint, queryParams, body, out var requestBytes);
        var sw = Stopwatch.StartNew();
        var (response, bytes) = await ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
        using var _ = response;
        sw.Stop();
        await AfterResponseAsync(response.StatusCode).ConfigureAwait(false);
        _logger?.ConnectSecureResponse(method.Method, LogValue.Path(endpoint), (int)response.StatusCode, requestBytes, bytes.Length, sw.ElapsedMilliseconds);
        return new ConnectSecureRawResponse((int)response.StatusCode, bytes, response.Content.Headers.ContentType?.MediaType);
    }

    private async Task<byte[]> SendAsync(
        HttpMethod method, string endpoint, Dictionary<string, string>? queryParams, object? body, CancellationToken cancellationToken) {
        using var request = BuildRequest(method, endpoint, queryParams, body, out var requestBytes);
        if (body is null) {
            _logger?.ConnectSecureRequest(method.Method, LogValue.Path(endpoint));
        } else {
            _logger?.ConnectSecureRequestWithBody(method.Method, LogValue.Path(endpoint), requestBytes);
        }

        var sw = Stopwatch.StartNew();
        var (response, bytes) = await ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
        using var _ = response;
        sw.Stop();
        await AfterResponseAsync(response.StatusCode).ConfigureAwait(false);

        var operation = $"{method.Method} {LogValue.Path(endpoint)}";
        if (!response.IsSuccessStatusCode) {
            ConnectSecureResponseSanitizer.LogFailure(
                _logger, operation, response.StatusCode, bytes.Length, sw.ElapsedMilliseconds, () => Encoding.UTF8.GetString(bytes));
            throw ConnectSecureResponseSanitizer.ApiException(operation, response.StatusCode, Encoding.UTF8.GetString(bytes));
        }
        _logger?.ConnectSecureResponse(method.Method, LogValue.Path(endpoint), (int)response.StatusCode, requestBytes, bytes.Length, sw.ElapsedMilliseconds);
        if (ConnectSecureResponseSanitizer.Refusal(operation, bytes) is { } refusal) {
            throw refusal;
        }
        return bytes;
    }

    /// <summary>How long one request may wait for ConnectSecure.</summary>
    internal TimeSpan RequestTimeout { get; set; } = DefaultRequestTimeout;

    private async Task<(HttpResponseMessage Response, byte[] Bytes)> ExchangeAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(RequestTimeout);
        HttpResponseMessage? response = null;
        try {
            response = await _httpClient.SendAsync(request, deadline.Token).ConfigureAwait(false);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token).ConfigureAwait(false);
            return (response, bytes);
        } catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested) {
            response?.Dispose();
            throw new TaskCanceledException(ex.Message, new TimeoutException(McpToolLimits.RequestTimeoutMessage(RequestTimeout)));
        } catch {
            response?.Dispose();
            throw;
        }
    }

    private HttpRequestMessage BuildRequest(
        HttpMethod method, string endpoint, Dictionary<string, string>? queryParams, object? body, out int requestBytes) {
        var request = new HttpRequestMessage(method, BuildUrl(endpoint, queryParams));
        ConnectSecureCredential.Apply(request, _credential);
        request.Headers.Add("X-POD-ID", _settings.PodId);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        requestBytes = 0;
        if (body is not null) {
            var json = body is JsonElement element ? element.GetRawText() : JsonSerializer.Serialize(body);
            requestBytes = Encoding.UTF8.GetByteCount(json);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        return request;
    }

    private async Task AfterResponseAsync(HttpStatusCode status) {
        if (status != HttpStatusCode.Unauthorized) {
            return;
        }
        if (_onRejected is null || await _onRejected().ConfigureAwait(false)) {
            throw new UnauthorizedAccessException("ConnectSecure ended this sign-in session.");
        }
    }

    internal string BuildUrl(string endpoint, Dictionary<string, string>? queryParams) {
        var path = endpoint.StartsWith('/') ? endpoint : "/" + endpoint;
        var url = _settings.Url.TrimEnd('/') + path;
        if (queryParams is null || queryParams.Count == 0) {
            return url;
        }
        var query = string.Join("&", queryParams.Select(kvp =>
            $"{Uri.EscapeDataString(kvp.Key)}={Uri.EscapeDataString(kvp.Value)}"));
        return url + (url.Contains('?', StringComparison.Ordinal) ? "&" : "?") + query;
    }

    private static T Deserialize<T>(byte[] bytes) {
        if (bytes.Length == 0) {
            return JsonSerializer.Deserialize<T>("null")!;
        }
        return JsonSerializer.Deserialize<T>(bytes) ?? throw new InvalidOperationException("Invalid API response");
    }
}
