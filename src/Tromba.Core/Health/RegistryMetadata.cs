using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tromba.Advisory;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Health;

/// <summary>Registry facts about one package (all versions), reduced to what the health checks need.</summary>
public sealed class PackageMetadata
{
    /// <summary>False when the registry has no such package (private feed, typo): no metadata signals are raised.</summary>
    public bool Found { get; set; } = true;
    /// <summary>Per normalized version (NuGet: normalized, case-folded; npm: exact).</summary>
    public Dictionary<string, VersionMetadata> Versions { get; set; } = new(StringComparer.Ordinal);
    public string? LatestVersion { get; set; }
    /// <summary>Most recent publish time of any listed version (UTC ISO-8601).</summary>
    public string? LatestPublished { get; set; }
    /// <summary>npm: version strings that were unpublished (time map without a versions entry).</summary>
    public bool HasUnpublished { get; set; }
}

public sealed class VersionMetadata
{
    public bool Listed { get; set; } = true;
    public string? Deprecated { get; set; }
    public List<string>? DeprecationReasons { get; set; }
    public string? Alternative { get; set; }
    public string? License { get; set; }
    public string? LicenseUrl { get; set; }
    public string? Authors { get; set; }
    public string? ProjectUrl { get; set; }
    public string? RepositoryUrl { get; set; }
}

public interface IRegistryMetadataSource
{
    string Name { get; }

    /// <summary>Metadata per (ecosystem, name) key "ecosystem/name-lower". Failures become operational errors, never throws.</summary>
    Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchAsync(IReadOnlyCollection<(string Ecosystem, string Name)> packages, CancellationToken ct);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(PackageMetadata))]
internal sealed partial class RegistryJsonContext : JsonSerializerContext;

/// <summary>
/// NuGet V3 registration (<c>registration5-gz-semver2</c>: listed flag, deprecation, publish dates; out-of-line pages followed
/// on the same origin) and the npm registry packument (<c>versions[v].deprecated</c>, <c>time</c>). ≤ 8 requests in flight;
/// results cached per package in the disk cache namespace <see cref="CacheNamespace"/>.
/// </summary>
public sealed class RegistryMetadataClient(AdvisoryHttp http, Action<string>? verbose = null, string? nugetBase = null, string? npmBase = null, Cache.DiskCache? cache = null) : IRegistryMetadataSource
{
    public const string CacheNamespace = "registry-meta-v2";
    public const string DefaultNuGetBase = "https://api.nuget.org/v3/registration5-gz-semver2/";
    public const string DefaultNpmBase = "https://registry.npmjs.org/";
    private const int MaxConcurrency = 8;
    private const int MaxPages = 64;

    private static readonly KeyValuePair<string, string>[] Headers = [new("Accept", "application/json")];

    private readonly string _nuget = Slash(string.IsNullOrWhiteSpace(nugetBase) ? DefaultNuGetBase : nugetBase.Trim());
    private readonly string _npm = Slash(string.IsNullOrWhiteSpace(npmBase) ? DefaultNpmBase : npmBase.Trim());

    public string Name => "NuGet/npm registry metadata";

    public static string Key(string ecosystem, string name) => ecosystem + "/" + (ecosystem == Ecosystems.NuGet ? name.ToLowerInvariant() : name);

    public async Task<(Dictionary<string, PackageMetadata> Packages, List<OperationalError> Errors)> FetchAsync(IReadOnlyCollection<(string Ecosystem, string Name)> packages, CancellationToken ct)
    {
        var result = new Dictionary<string, PackageMetadata>(StringComparer.Ordinal);
        var errors = new List<OperationalError>();
        var todo = packages.Select(p => (p.Ecosystem, p.Name, Key: Key(p.Ecosystem, p.Name))).DistinctBy(p => p.Key).OrderBy(p => p.Key, StringComparer.Ordinal).ToList();
        using var gate = new SemaphoreSlim(MaxConcurrency);
        var tasks = todo.Select(async p =>
        {
            if (cache is not null && cache.TryGet(CacheNamespace, p.Key, RegistryJsonContext.Default.PackageMetadata, out var cached))
            {
                return (p.Key, Meta: (PackageMetadata?)cached, Error: (string?)null);
            }

            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var meta = p.Ecosystem == Ecosystems.NuGet ? await NuGetAsync(p.Name, ct).ConfigureAwait(false) : await NpmAsync(p.Name, ct).ConfigureAwait(false);
                if (cache is not null && cache.Set(CacheNamespace, p.Key, meta, RegistryJsonContext.Default.PackageMetadata) is { } err)
                {
                    verbose?.Invoke($"registry metadata cache write skipped for {p.Key}: {err}");
                }

                return (p.Key, Meta: meta, Error: null);
            }
            catch (AdvisoryHttpException ex)
            {
                return (p.Key, Meta: null, Error: UrlRedaction.SanitizeErrorText(ex.Message));
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        foreach (var (key, meta, error) in await Task.WhenAll(tasks).ConfigureAwait(false))
        {
            if (meta is not null)
            {
                result[key] = meta;
            }
            else
            {
                errors.Add(new OperationalError { Code = "REGISTRY_METADATA_ERROR", Scope = key, Message = error ?? "unknown error" });
            }
        }

        verbose?.Invoke($"registry metadata: {result.Count} packages resolved, {errors.Count} failed");
        return (result, errors);
    }

    private async Task<PackageMetadata> NuGetAsync(string id, CancellationToken ct)
    {
        var indexUrl = _nuget + Uri.EscapeDataString(id.ToLowerInvariant()) + "/index.json";
        var body = await GetOrNullAsync(indexUrl, ct).ConfigureAwait(false);
        if (body is null)
        {
            return new PackageMetadata { Found = false };
        }

        var meta = new PackageMetadata();
        DateTimeOffset? latest = null;
        string? latestVersion = null;
        var origin = new Uri(indexUrl).GetLeftPart(UriPartial.Authority);
        using var doc = Tromba.Enrichment.KevEnricher.Parse(body, "malformed NuGet registration index");
        var pages = 0;
        foreach (var page in JsonArray(doc.RootElement, "items"))
        {
            if (JsonArray(page, "items").Any())
            {
                Leaves(page);
                continue;
            }

            // Large packages keep pages out of line: follow @id on the registration origin only.
            var pageUrl = JsonUtil.Str(page, "@id");
            if (pageUrl.Length == 0 || !pageUrl.StartsWith(origin + "/", StringComparison.OrdinalIgnoreCase) || ++pages > MaxPages)
            {
                continue;
            }

            var pageBody = await GetOrNullAsync(pageUrl, ct).ConfigureAwait(false);
            if (pageBody is null)
            {
                continue;
            }

            using var pdoc = Tromba.Enrichment.KevEnricher.Parse(pageBody, "malformed NuGet registration page");
            Leaves(pdoc.RootElement);
        }

        void Leaves(JsonElement page)
        {
            foreach (var leaf in JsonArray(page, "items"))
            {
                if (!leaf.TryGetProperty("catalogEntry", out var ce) || ce.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var version = NuGetVersion.Normalize(JsonUtil.Str(ce, "version")).ToLowerInvariant();
                if (version.Length == 0)
                {
                    continue;
                }

                var published = ParseTime(JsonUtil.Str(ce, "published"));
                // NuGet marks unlisted packages with "listed": false and a 1900-01-01 publish date.
                var listed = !(ce.TryGetProperty("listed", out var l) && l.ValueKind == JsonValueKind.False) && !(published is { Year: <= 1900 });
                var vm = new VersionMetadata
                {
                    Listed = listed,
                    License = NullIfEmpty(JsonUtil.Str(ce, "licenseExpression")),
                    LicenseUrl = NullIfEmpty(JsonUtil.Str(ce, "licenseUrl")),
                    Authors = NullIfEmpty(JsonUtil.Str(ce, "authors")),
                    ProjectUrl = NullIfEmpty(JsonUtil.Str(ce, "projectUrl")),
                };
                if (ce.TryGetProperty("deprecation", out var dep) && dep.ValueKind == JsonValueKind.Object)
                {
                    var reasons = JsonUtil.StringArray(dep, "reasons").ToList();
                    vm.DeprecationReasons = reasons.Count > 0 ? reasons : null;
                    var msg = JsonUtil.Str(dep, "message").Trim();
                    vm.Deprecated = msg.Length > 0 ? msg : reasons.Count > 0 ? string.Join(", ", reasons) : "deprecated";
                    if (dep.TryGetProperty("alternatePackage", out var alt) && alt.ValueKind == JsonValueKind.Object && JsonUtil.Str(alt, "id").Trim() is { Length: > 0 } altId)
                    {
                        vm.Alternative = altId;
                    }
                }

                meta.Versions[version] = vm;
                if (listed && published is { } pt && (latest is null || pt > latest))
                {
                    latest = pt;
                    latestVersion = version;
                }
            }
        }

        meta.LatestPublished = latest is { } lp ? Coordinates.Utc(lp) : null;
        meta.LatestVersion = latestVersion;
        return meta;
    }

    private async Task<PackageMetadata> NpmAsync(string name, CancellationToken ct)
    {
        // Scoped names keep '@' and encode the slash (registry convention).
        var path = name.StartsWith('@') ? "@" + Uri.EscapeDataString(name[1..]) : Uri.EscapeDataString(name);
        var body = await GetOrNullAsync(_npm + path, ct).ConfigureAwait(false);
        if (body is null)
        {
            return new PackageMetadata { Found = false };
        }

        var meta = new PackageMetadata();
        using var doc = Tromba.Enrichment.KevEnricher.Parse(body, "malformed npm packument");
        var root = doc.RootElement;
        if (root.TryGetProperty("dist-tags", out var tags) && tags.ValueKind == JsonValueKind.Object)
        {
            meta.LatestVersion = JsonUtil.Str(tags, "latest") is { Length: > 0 } lv ? lv : null;
        }

        foreach (var v in JsonUtil.ObjectProps(root, "versions"))
        {
            var vm = new VersionMetadata();
            if (v.Value.ValueKind == JsonValueKind.Object)
            {
                if (v.Value.TryGetProperty("deprecated", out var d) && d.ValueKind == JsonValueKind.String && d.GetString() is { Length: > 0 } msg)
                {
                    vm.Deprecated = msg.Trim();
                }

                vm.License = Engine.LocalPackageMetadataReader.ReadNpmLicenseField(v.Value);
                vm.Authors = Engine.LocalPackageMetadataReader.ReadNpmAuthor(v.Value);
                vm.ProjectUrl = NullIfEmpty(JsonUtil.Str(v.Value, "homepage"));
                vm.RepositoryUrl = Engine.LocalPackageMetadataReader.ReadNpmRepository(v.Value);
            }

            meta.Versions[v.Name] = vm;
        }

        DateTimeOffset? latest = null;
        foreach (var t in JsonUtil.ObjectProps(root, "time"))
        {
            if (t.Name is "created" or "modified")
            {
                continue;
            }

            if (t.Name == "unpublished")
            {
                meta.HasUnpublished = true;
                continue;
            }

            if (!meta.Versions.ContainsKey(t.Name))
            {
                meta.HasUnpublished = true;
                continue;
            }

            if (t.Value.ValueKind == JsonValueKind.String && ParseTime(t.Value.GetString() ?? "") is { } pt && (latest is null || pt > latest))
            {
                latest = pt;
            }
        }

        meta.LatestPublished = latest is { } lp ? Coordinates.Utc(lp) : null;
        return meta;
    }

    private async Task<byte[]?> GetOrNullAsync(string url, CancellationToken ct)
    {
        try
        {
            return (await http.SendAsync(HttpMethod.Get, url, null, Headers, ct).ConfigureAwait(false)).Body;
        }
        catch (AdvisoryHttpException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
        {
            return null;
        }
    }

    private static IEnumerable<JsonElement> JsonArray(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array ? a.EnumerateArray() : [];

    internal static DateTimeOffset? ParseTime(string s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;

    private static string Slash(string s) => s.EndsWith('/') ? s : s + "/";

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
