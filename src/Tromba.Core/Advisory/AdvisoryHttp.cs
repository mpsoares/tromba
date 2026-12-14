using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using Tromba.Model;

namespace Tromba.Advisory;

/// <summary>Operational HTTP failure. Messages carry only redacted URLs, never headers or tokens.</summary>
public sealed class AdvisoryHttpException : Exception
{
    public AdvisoryHttpException()
    {
    }

    public AdvisoryHttpException(string message) : base(message)
    {
    }

    public AdvisoryHttpException(string message, Exception inner) : base(message, inner)
    {
    }

    public HttpStatusCode? StatusCode { get; init; }
}

/// <summary>Successful (2xx) response: bounded body plus headers needed by callers (Link pagination).</summary>
public sealed record HttpPayload(byte[] Body, string? LinkHeader);

/// <summary>Retry/timeout policy shared by the network providers.</summary>
public sealed class HttpPolicy
{
    public Action<bool>? Retrying { get; init; }
    public Action<int, int>? AdvisoryBatch { get; init; }
    public const int DefaultMaxRetries = 3;
    public const long MaxResponseBytes = 32L * 1024 * 1024;
    public static readonly TimeSpan DefaultRetryBaseDelay = TimeSpan.FromMilliseconds(250);

    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);
    public int MaxRetries { get; init; } = DefaultMaxRetries;
    public TimeSpan RetryBaseDelay { get; init; } = DefaultRetryBaseDelay;
    public long MaxBytes { get; init; } = MaxResponseBytes;
    /// <summary>Backoff sleep; injectable so tests run without wall-clock waits.</summary>
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;
    /// <summary>Clock used to evaluate HTTP-date Retry-After values.</summary>
    public Func<DateTimeOffset> Clock { get; init; } = () => DateTimeOffset.UtcNow;
}

/// <summary>
/// Thin request executor over a shared per-scan <see cref="HttpClient"/>: per-attempt timeout via linked CTS, retry on
/// 429/503/transient network errors with exponential backoff honouring Retry-After, bounded body reads.
/// </summary>
public sealed class AdvisoryHttp(HttpClient client, HttpPolicy policy)
{
    public static readonly string UserAgent = $"{ToolInfo.Name}/{ToolInfo.Version} (+https://github.com/mpsoares/tromba)";

    public HttpPolicy Policy { get; } = policy;

    public async Task<HttpPayload> SendAsync(HttpMethod method, string url, byte[]? jsonBody, IReadOnlyList<KeyValuePair<string, string>> headers, CancellationToken ct)
    {
        var safeUrl = UrlRedaction.SanitizeUrl(url);
        var verb = method.Method;
        AdvisoryHttpException? last = null;
        for (var attempt = 0; attempt <= Policy.MaxRetries; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            using var req = new HttpRequestMessage(method, url);
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            foreach (var (k, v) in headers)
            {
                req.Headers.TryAddWithoutValidation(k, v);
            }

            if (jsonBody is not null)
            {
                req.Content = new ByteArrayContent(jsonBody);
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Policy.Timeout);
            HttpResponseMessage resp;
            try
            {
                resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // Per-request timeout: treated as terminal for this request (parity with Vigil's client timeout).
                throw new AdvisoryHttpException($"HTTP {verb} {safeUrl} timed out after {Policy.Timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)}s");
            }
            catch (HttpRequestException ex)
            {
                last = new AdvisoryHttpException($"HTTP {verb} {safeUrl} failed: {UrlRedaction.SanitizeErrorText(ex.Message)}");
                if (attempt < Policy.MaxRetries)
                {
                    Policy.Retrying?.Invoke(false);
                    await Policy.Delay(Backoff(attempt, null), ct).ConfigureAwait(false);
                    continue;
                }

                throw last;
            }

            using (resp)
            {
                byte[] body;
                try
                {
                    body = await ReadBoundedAsync(resp.Content, safeUrl, cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new AdvisoryHttpException($"HTTP {verb} {safeUrl} timed out after {Policy.Timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)}s");
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException)
                {
                    last = new AdvisoryHttpException($"HTTP {verb} {safeUrl} failed while reading response: {UrlRedaction.SanitizeErrorText(ex.Message)}");
                    if (attempt < Policy.MaxRetries)
                    {
                        Policy.Retrying?.Invoke(false);
                        await Policy.Delay(Backoff(attempt, null), ct).ConfigureAwait(false);
                        continue;
                    }

                    throw last;
                }

                var status = (int)resp.StatusCode;
                if (resp.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
                {
                    last = new AdvisoryHttpException($"HTTP {status} from {safeUrl}") { StatusCode = resp.StatusCode };
                    if (attempt < Policy.MaxRetries)
                    {
                        Policy.Retrying?.Invoke(resp.StatusCode == HttpStatusCode.TooManyRequests);
                        await Policy.Delay(Backoff(attempt, resp.Headers.RetryAfter), ct).ConfigureAwait(false);
                        continue;
                    }

                    throw last;
                }

                if (status is < 200 or >= 300)
                {
                    throw new AdvisoryHttpException($"HTTP {status} from {safeUrl}") { StatusCode = resp.StatusCode };
                }

                var link = resp.Headers.TryGetValues("Link", out var lv) ? string.Join(",", lv) : null;
                return new HttpPayload(body, link);
            }
        }

        throw last ?? new AdvisoryHttpException($"HTTP {verb} {safeUrl} failed");
    }

    /// <summary>Retry-After (delta-seconds or HTTP-date) wins; otherwise base·2^attempt.</summary>
    internal TimeSpan Backoff(int attempt, RetryConditionHeaderValue? retryAfter)
    {
        if (retryAfter?.Delta is { } delta && delta >= TimeSpan.Zero)
        {
            return delta;
        }

        if (retryAfter?.Date is { } date)
        {
            var d = date - Policy.Clock();
            return d > TimeSpan.Zero ? d : TimeSpan.Zero;
        }

        return Policy.RetryBaseDelay * (1 << attempt);
    }

    private async Task<byte[]> ReadBoundedAsync(HttpContent content, string safeUrl, CancellationToken ct)
    {
        var declared = content.Headers.ContentLength;
        if (declared > Policy.MaxBytes)
        {
            throw new AdvisoryHttpException($"response from {safeUrl} exceeds {Policy.MaxBytes} byte limit");
        }

        var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var ms = new MemoryStream();
            var buf = new byte[81920];
            int n;
            while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                if (ms.Length + n > Policy.MaxBytes)
                {
                    throw new AdvisoryHttpException($"response from {safeUrl} exceeds {Policy.MaxBytes} byte limit");
                }

                ms.Write(buf, 0, n);
            }

            if (declared is { } len && len != ms.Length)
            {
                throw new IOException($"truncated response: Content-Length {len}, received {ms.Length}");
            }

            return ms.ToArray();
        }
    }
}

public static class UrlRedaction
{
    /// <summary>Strip userinfo and query string (tokens, affects[] lists) from a URL for display.</summary>
    public static string SanitizeUrl(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var u))
        {
            return raw;
        }

        var b = new UriBuilder(u) { UserName = "", Password = "", Query = "", Fragment = "" };
        var s = b.Uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped);
        // Uri normalises an empty path to "/"; keep the caller's form so "base" + "/advisories" stays single-slashed.
        var rawPath = raw.Split('?', '#')[0];
        return s.EndsWith('/') && !rawPath.EndsWith('/') ? s[..^1] : s;
    }

    /// <summary>Remove userinfo from any absolute URL embedded in free text.</summary>
    public static string SanitizeErrorText(string msg)
    {
        var fields = msg.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < fields.Length; i++)
        {
            var trimmed = fields[i].Trim('"', '\'', '(', ')', ':', ',', ';');
            if (trimmed.Contains("://", StringComparison.Ordinal) && trimmed.Contains('@', StringComparison.Ordinal)
                && Uri.TryCreate(trimmed, UriKind.Absolute, out var u) && u.UserInfo.Length > 0)
            {
                var clean = new UriBuilder(u) { UserName = "", Password = "" }.Uri.ToString();
                fields[i] = fields[i].Replace(trimmed, clean, StringComparison.Ordinal);
            }
        }

        return string.Join(' ', fields);
    }
}

public static class LinkHeader
{
    /// <summary>RFC 8288 rel="next" target, or null.</summary>
    public static string? Next(string? header)
    {
        if (string.IsNullOrWhiteSpace(header))
        {
            return null;
        }

        foreach (var part in header.Split(','))
        {
            var segs = part.Trim().Split(';');
            if (segs.Length < 2)
            {
                continue;
            }

            if (!segs.Skip(1).Any(s => s.Contains("rel=\"next\"", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var u = segs[0].Trim();
            if (u.StartsWith('<') && u.EndsWith('>'))
            {
                return u[1..^1];
            }
        }

        return null;
    }
}

internal static class Coordinates
{
    /// <summary>Drop empty name/version, dedupe, sort (ecosystem, name, version) ordinally.</summary>
    public static List<PackageCoordinate> Dedupe(IEnumerable<PackageCoordinate> coords) =>
        coords.Where(c => c.Name.Length > 0 && c.ResolvedVersion.Length > 0)
            .Distinct()
            .OrderBy(c => c.Ecosystem, StringComparer.Ordinal)
            .ThenBy(c => c.Name, StringComparer.Ordinal)
            .ThenBy(c => c.ResolvedVersion, StringComparer.Ordinal)
            .ToList();

    public static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
