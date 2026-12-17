using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Portal;

public sealed record PortalEffectivePolicy(
    string? ProjectSlug,
    Guid? ProjectId,
    IReadOnlyList<PortalLicenseRule> LicenseRules,
    IReadOnlyList<PortalSuppressionRule> Suppressions);

public sealed record PortalLicenseRule(
    string SpdxId,
    string Decision,
    string Scope,
    DateTimeOffset UpdatedAt);

public sealed record PortalSuppressionRule(
    Guid Id,
    string TargetType,
    string TargetValue,
    string ReasonType,
    string Justification,
    DateTimeOffset ExpiresAt,
    string Scope);

public sealed record PortalScanPackage(
    string Ecosystem,
    string Name,
    string Version,
    bool IsTransitive,
    string? License = null);

/// <summary>
/// Static reachability verdict for one finding (report schema 1.4.0 <c>reachability</c>). Information only: the portal
/// never lets it change severity, SLA, alerts or policy. Absent means "not analysed", which is not the same as unknown.
/// </summary>
public sealed record PortalReachability(
    string Status,
    string? Level = null,
    IReadOnlyList<string>? Symbols = null,
    IReadOnlyList<string>? Evidence = null,
    string? Reason = null);

public sealed record PortalScanFinding(
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string Type,
    string ExternalId,
    string Severity,
    string? FixedVersion,
    decimal? EpssScore,
    bool IsKev,
    bool IsSuppressed = false,
    PortalReachability? Reachability = null);

public sealed record PortalLocalSuppression(
    string TargetType,
    string TargetValue,
    string ReasonType,
    string Justification,
    DateTimeOffset ExpiresAt,
    string? Author = null);

public sealed record PortalScanUploadRequest(
    string ProjectSlug,
    string? ProjectName,
    string? DefaultBranch,
    string? RepositoryUrl,
    string Branch,
    string CommitSha,
    string Source,
    DateTimeOffset ScannedAt,
    IReadOnlyList<PortalScanPackage> Packages,
    IReadOnlyList<PortalScanFinding> Findings,
    IReadOnlyList<PortalLocalSuppression>? LocalSuppressions = null);

public sealed record PortalScanUploadResponse(
    Guid ScanId,
    Guid ProjectId,
    string ProjectSlug,
    string Branch,
    string CommitSha,
    bool DefaultBranchUpdated);

public sealed record PortalContext(
    Uri BaseUri,
    string ApiKey,
    string ProjectSlug,
    string ProjectName,
    string Branch,
    string DefaultBranch,
    string CommitSha,
    string? RepositoryUrl)
{
    public static PortalContext? Resolve(
        ScanOptions opts,
        string displayTarget,
        string? sourceRevision,
        Func<string, string?> env,
        List<string> warnings)
    {
        var rawUrl = !string.IsNullOrWhiteSpace(opts.PortalUrl)
            ? opts.PortalUrl.Trim()
            : env("TROMBA_PORTAL_URL")?.Trim();

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var baseUri)
            || (baseUri.Scheme != Uri.UriSchemeHttp && baseUri.Scheme != Uri.UriSchemeHttps))
        {
            warnings.Add($"portal URL \"{rawUrl}\" is invalid (expected http:// or https://); continuing in degraded fallback mode with local policy");
            return null;
        }

        var apiKey = !string.IsNullOrWhiteSpace(opts.ApiKey)
            ? opts.ApiKey.Trim()
            : env("TROMBA_API_KEY")?.Trim();

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            warnings.Add("portal URL is configured without an API key (--api-key or TROMBA_API_KEY); continuing in degraded fallback mode with local policy");
            return null;
        }

        var repoDir = Directory.Exists(displayTarget)
            ? displayTarget
            : Path.GetDirectoryName(displayTarget) ?? displayTarget;

        var rawProjectName = FirstNonEmpty(
            opts.PortalProject,
            env("TROMBA_PORTAL_PROJECT"),
            env("BUILD_REPOSITORY_NAME"),
            env("CI_PROJECT_NAME"),
            ExtractRepoName(env("GITHUB_REPOSITORY")),
            Path.GetFileName(repoDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
            "default-project")!;

        var projectSlug = NormalizeSlug(FirstNonEmpty(
            opts.PortalProject,
            env("TROMBA_PORTAL_PROJECT"),
            env("GITHUB_REPOSITORY"),
            env("CI_PROJECT_PATH"),
            rawProjectName)!);

        var (gitBranch, gitSha, gitDefaultBranch) = ReadGitHead(repoDir);

        var branch = FirstNonEmpty(
            opts.PortalBranch,
            env("TROMBA_PORTAL_BRANCH"),
            env("GITHUB_REF_NAME"),
            env("BUILD_SOURCEBRANCHNAME"),
            env("CI_COMMIT_REF_NAME"),
            gitBranch,
            "main")!;

        var defaultBranch = FirstNonEmpty(
            opts.PortalDefaultBranch,
            env("TROMBA_PORTAL_DEFAULT_BRANCH"),
            env("CI_DEFAULT_BRANCH"),
            gitDefaultBranch,
            "main")!;

        var commitSha = FirstNonEmpty(
            sourceRevision,
            env("GITHUB_SHA"),
            env("BUILD_SOURCEVERSION"),
            env("CI_COMMIT_SHA"),
            gitSha,
            "unknown")!;

        var repoUrl = FirstNonEmpty(
            env("BUILD_REPOSITORY_URI"),
            env("CI_PROJECT_URL"),
            CombineGitHubRepoUrl(env("GITHUB_SERVER_URL"), env("GITHUB_REPOSITORY")));

        var normalizedBase = new Uri(baseUri.ToString().TrimEnd('/') + "/");
        return new PortalContext(
            normalizedBase,
            apiKey,
            projectSlug,
            rawProjectName,
            branch,
            defaultBranch,
            commitSha,
            repoUrl);
    }

    private static string? FirstNonEmpty(params string?[] values)
    {
        foreach (var v in values)
        {
            if (!string.IsNullOrWhiteSpace(v))
            {
                return v.Trim();
            }
        }
        return null;
    }

    private static string? ExtractRepoName(string? ownerAndRepo)
    {
        if (string.IsNullOrWhiteSpace(ownerAndRepo)) return null;
        var idx = ownerAndRepo.LastIndexOf('/');
        return idx >= 0 && idx + 1 < ownerAndRepo.Length ? ownerAndRepo[(idx + 1)..] : ownerAndRepo;
    }

    private static string? CombineGitHubRepoUrl(string? serverUrl, string? repo)
    {
        if (string.IsNullOrWhiteSpace(serverUrl) || string.IsNullOrWhiteSpace(repo)) return null;
        return $"{serverUrl.Trim().TrimEnd('/')}/{repo.Trim().TrimStart('/')}";
    }

    internal static string NormalizeSlug(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw.Trim().ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
            }
            else if (ch is '/' or ' ' or '\\')
            {
                sb.Append('-');
            }
        }
        var result = sb.ToString().Trim('-');
        return result.Length > 0 ? result[..Math.Min(150, result.Length)] : "default-project";
    }

    private static (string? Branch, string? CommitSha, string? DefaultBranch) ReadGitHead(string startDir)
    {
        try
        {
            for (var cur = Path.GetFullPath(startDir); cur is not null; cur = Path.GetDirectoryName(cur))
            {
                var dotGit = Path.Combine(cur, ".git");
                string? gitDir = null;
                if (Directory.Exists(dotGit))
                {
                    gitDir = dotGit;
                }
                else if (File.Exists(dotGit))
                {
                    var line = File.ReadAllText(dotGit).Trim();
                    if (line.StartsWith("gitdir:", StringComparison.OrdinalIgnoreCase))
                    {
                        var rel = line["gitdir:".Length..].Trim();
                        gitDir = Path.GetFullPath(rel, cur);
                    }
                }

                if (gitDir is null) continue;

                string? defaultBranch = null;
                var originHeadPath = Path.Combine(gitDir, "refs", "remotes", "origin", "HEAD");
                if (File.Exists(originHeadPath))
                {
                    var originHead = File.ReadAllText(originHeadPath).Trim();
                    const string prefix = "ref: refs/remotes/origin/";
                    if (originHead.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        defaultBranch = originHead[prefix.Length..].Trim();
                    }
                }

                var headPath = Path.Combine(gitDir, "HEAD");
                if (!File.Exists(headPath)) return (null, null, defaultBranch);

                var head = File.ReadAllText(headPath).Trim();
                if (head.StartsWith("ref:", StringComparison.OrdinalIgnoreCase))
                {
                    var refName = head["ref:".Length..].Trim();
                    var branch = refName.StartsWith("refs/heads/", StringComparison.Ordinal)
                        ? refName["refs/heads/".Length..]
                        : refName;
                    var refFile = Path.Combine(gitDir, refName.Replace('/', Path.DirectorySeparatorChar));
                    string? sha = File.Exists(refFile) ? File.ReadAllText(refFile).Trim() : null;
                    return (branch, sha is { Length: >= 7 } ? sha : null, defaultBranch);
                }

                return (null, head.Length >= 7 ? head : null, defaultBranch);
            }
        }
        catch
        {
            // Best-effort git metadata discovery; never fail a scan.
        }

        return (null, null, null);
    }
}

public sealed record PortalPolicyFetchResult(
    PortalEffectivePolicy? Policy,
    bool Degraded,
    bool FromCache,
    string? Warning);

public sealed record PortalScanUploadResult(
    PortalScanUploadResponse? Response,
    bool Degraded,
    string? Warning);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(PortalEffectivePolicy))]
[JsonSerializable(typeof(PortalScanUploadRequest))]
[JsonSerializable(typeof(PortalScanUploadResponse))]
internal partial class PortalJsonContext : JsonSerializerContext;

public static class PortalClient
{
    private const string ApiKeyHeader = "X-Api-Key";
    private const string CacheNamespace = "portal-policy";

    public static async Task<PortalPolicyFetchResult> FetchPolicyAsync(
        PortalContext context,
        HttpClient http,
        TimeSpan timeout,
        DiskCache? cache,
        Action<string> verbose,
        CancellationToken ct)
    {
        var cacheKey = $"{context.BaseUri}::{context.ProjectSlug}";

        try
        {
            var projectUri = new Uri(context.BaseUri, $"api/v1/policy?project={Uri.EscapeDataString(context.ProjectSlug)}");
            var (status, body) = await GetWithApiKeyAsync(http, projectUri, context.ApiKey, timeout, ct).ConfigureAwait(false);

            // First-ever scan for a new project slug: fall back to global policy endpoint.
            if (status == HttpStatusCode.NotFound)
            {
                verbose($"portal project \"{context.ProjectSlug}\" not found yet; fetching global policy");
                var globalUri = new Uri(context.BaseUri, "api/v1/policy");
                (status, body) = await GetWithApiKeyAsync(http, globalUri, context.ApiKey, timeout, ct).ConfigureAwait(false);
            }

            if (status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                return TryFallbackToCache(
                    cache,
                    cacheKey,
                    $"portal policy sync failed (HTTP {(int)status} {status}); continuing in degraded fallback mode with local policy");
            }

            if ((int)status < 200 || (int)status >= 300)
            {
                return TryFallbackToCache(
                    cache,
                    cacheKey,
                    $"portal policy sync failed (HTTP {(int)status}); continuing in degraded fallback mode with local policy");
            }

            var policy = JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalEffectivePolicy);
            if (policy is null)
            {
                return TryFallbackToCache(
                    cache,
                    cacheKey,
                    "portal returned an empty policy response; continuing in degraded fallback mode with local policy");
            }

            cache?.Set(CacheNamespace, cacheKey, policy, PortalJsonContext.Default.PortalEffectivePolicy);
            verbose($"fetched portal policy ({policy.LicenseRules.Count} license rule(s), {policy.Suppressions.Count} active suppression(s))");
            return new PortalPolicyFetchResult(policy, Degraded: false, FromCache: false, Warning: null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            var reason = ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message;
            return TryFallbackToCache(
                cache,
                cacheKey,
                $"portal unreachable at {context.BaseUri} ({reason}); continuing in degraded fallback mode with local policy");
        }
    }

    public static void ApplyPolicy(ScanOptions opts, PortalEffectivePolicy policy)
    {
        var approvedLicenses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in policy.LicenseRules)
        {
            var spdx = rule.SpdxId?.Trim();
            if (string.IsNullOrWhiteSpace(spdx)) continue;

            if (string.Equals(rule.Decision, "Denied", StringComparison.OrdinalIgnoreCase))
            {
                if (!opts.DenyLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase))
                {
                    opts.DenyLicenses.Add(spdx);
                }
                opts.Licenses = true;
            }
            else if (string.Equals(rule.Decision, "Approved", StringComparison.OrdinalIgnoreCase))
            {
                approvedLicenses.Add(spdx);
                if (!opts.DenyLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase)
                    && !opts.AllowLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase))
                {
                    opts.AllowLicenses.Add(spdx);
                }
            }
            else if (string.Equals(rule.Decision, "ReviewRequired", StringComparison.OrdinalIgnoreCase))
            {
                opts.Licenses = true;
            }
        }

        foreach (var sup in policy.Suppressions)
        {
            var target = sup.TargetValue?.Trim();
            if (string.IsNullOrWhiteSpace(target)) continue;

            var expiresDate = sup.ExpiresAt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var kind = MapReasonToKind(sup.ReasonType);

            if (string.Equals(sup.TargetType, "Cve", StringComparison.OrdinalIgnoreCase))
            {
                opts.Suppressions.Add(new SuppressionRule
                {
                    Id = target,
                    Kind = kind,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });
            }
            else if (string.Equals(sup.TargetType, "License", StringComparison.OrdinalIgnoreCase))
            {
                // An approved license suppression overrides a denied license rule for this scan.
                opts.DenyLicenses.RemoveAll(id => string.Equals(id, target, StringComparison.OrdinalIgnoreCase));
                if (!opts.AllowLicenses.Contains(target, StringComparer.OrdinalIgnoreCase))
                {
                    opts.AllowLicenses.Add(target);
                }
            }
            else if (string.Equals(sup.TargetType, "Package", StringComparison.OrdinalIgnoreCase))
            {
                opts.Suppressions.Add(new SuppressionRule
                {
                    Id = "*",
                    Package = target,
                    Kind = kind,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });

                opts.LicenseConfig ??= new LicenseConfig();
                opts.LicenseConfig.Allow ??= [];
                var at = target.IndexOf('@', StringComparison.Ordinal);
                var pkgNameOnly = at > 0 ? target[..at] : target;
                opts.LicenseConfig.Allow.Add(new LicenseAllowRule
                {
                    Package = pkgNameOnly,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });
            }
        }
    }

    public static PortalScanUploadRequest BuildUploadRequest(
        PortalContext context,
        IReadOnlyList<PackageOccurrence> occurrences,
        IReadOnlyList<Finding> activeFindings,
        IReadOnlyList<SuppressedFinding>? suppressedFindings,
        LicenseSummary? licenses,
        IReadOnlyList<SuppressionRule>? configuredSuppressions,
        DateTimeOffset scannedAt)
    {
        var licenseLookup = new Dictionary<(string Eco, string Name, string Ver), string>();
        if (licenses?.Packages is { Count: > 0 } licPkgs)
        {
            foreach (var lp in licPkgs)
            {
                var lic = lp.License?.Trim();
                if (string.IsNullOrWhiteSpace(lic)) continue;
                var key = (lp.Ecosystem.Trim().ToLowerInvariant(), lp.Name.Trim(), lp.ResolvedVersion.Trim());
                licenseLookup.TryAdd(key, lic);
            }
        }

        // Deduplicate SBOM packages; direct wins over transitive if a package appears in both roles.
        var packageMap = new Dictionary<(string Eco, string Name, string Ver), (bool IsTransitive, string? License)>();
        foreach (var occ in occurrences)
        {
            var eco = occ.Ecosystem.Trim().ToLowerInvariant();
            var name = occ.Name.Trim();
            var ver = occ.ResolvedVersion.Trim();
            if (eco.Length == 0 || name.Length == 0 || ver.Length == 0) continue;

            var isTransitive = !string.Equals(occ.DependencyContext, DependencyRelationships.Direct, StringComparison.OrdinalIgnoreCase);
            var key = (eco, name, ver);
            licenseLookup.TryGetValue(key, out var detectedLic);
            var lic = !string.IsNullOrWhiteSpace(detectedLic)
                ? detectedLic
                : string.IsNullOrWhiteSpace(occ.License) ? null : occ.License.Trim();

            if (packageMap.TryGetValue(key, out var existing))
            {
                packageMap[key] = (existing.IsTransitive && isTransitive, existing.License ?? lic);
            }
            else
            {
                packageMap[key] = (isTransitive, lic);
            }
        }

        var packages = packageMap
            .OrderBy(kvp => kvp.Key.Eco, StringComparer.Ordinal)
            .ThenBy(kvp => kvp.Key.Name, StringComparer.Ordinal)
            .ThenBy(kvp => kvp.Key.Ver, StringComparer.Ordinal)
            .Select(kvp => new PortalScanPackage(kvp.Key.Eco, kvp.Key.Name, kvp.Key.Ver, kvp.Value.IsTransitive, kvp.Value.License))
            .ToList();

        // Include active + suppressed vulnerability findings so the Portal keeps suppressed findings
        // in Suppressed state instead of marking them Resolved.
        var findingMap = new Dictionary<(string Eco, string Name, string Ver, string ExternalId), PortalScanFinding>();

        void AddVulnFindings(IEnumerable<Finding> items, bool isSuppressed)
        {
            foreach (var f in items)
            {
                var eco = f.Package.Ecosystem.Trim().ToLowerInvariant();
                var name = f.Package.Name.Trim();
                var ver = f.Package.ResolvedVersion.Trim();
                var externalId = SelectExternalId(f.Advisory);
                var key = (eco, name, ver, externalId);
                var reachability = ToPortalReachability(f.Reachability);
                if (findingMap.TryGetValue(key, out var existing))
                {
                    // Two advisories can share an external id. Keep the first finding but never let the dropped one hide a
                    // more reachable verdict. Active-vs-suppressed duplicates stay as before: suppressed findings are not analysed.
                    if (existing.IsSuppressed == isSuppressed)
                    {
                        findingMap[key] = existing with { Reachability = MergeReachability(existing.Reachability, reachability) };
                    }

                    continue;
                }

                decimal? epss = null;
                if (f.ThreatIntel?.EpssScore is { } rawEpss && double.IsFinite(rawEpss))
                {
                    epss = Math.Clamp(Math.Round((decimal)rawEpss, 5), 0m, 1m);
                }

                findingMap[key] = new PortalScanFinding(
                    Ecosystem: eco,
                    PackageName: name,
                    PackageVersion: ver,
                    Type: "Vulnerability",
                    ExternalId: externalId,
                    Severity: MapSeverity(f.Severity.Normalized),
                    FixedVersion: f.SuggestedVersion,
                    EpssScore: epss,
                    IsKev: f.ThreatIntel?.KnownExploited == true,
                    IsSuppressed: isSuppressed,
                    Reachability: reachability);
            }
        }

        AddVulnFindings(activeFindings, isSuppressed: false);
        if (suppressedFindings is { Count: > 0 })
        {
            AddVulnFindings(suppressedFindings.Select(s => s.Finding), isSuppressed: true);
        }

        if (licenses?.PolicyViolations is { Count: > 0 } violations)
        {
            foreach (var v in violations)
            {
                var eco = v.Ecosystem.Trim().ToLowerInvariant();
                var name = v.Package.Trim();
                var ver = v.ResolvedVersion.Trim();
                var spdx = (v.MatchedLicense ?? v.License).Trim();
                var key = (eco, name, ver, spdx);
                if (findingMap.ContainsKey(key)) continue;

                var severity = string.Equals(v.Rule, "deny-license", StringComparison.OrdinalIgnoreCase)
                    ? "High"
                    : "Medium";

                findingMap[key] = new PortalScanFinding(
                    Ecosystem: eco,
                    PackageName: name,
                    PackageVersion: ver,
                    Type: "License",
                    ExternalId: spdx,
                    Severity: severity,
                    FixedVersion: null,
                    EpssScore: null,
                    IsKev: false,
                    IsSuppressed: false);
            }
        }

        List<PortalLocalSuppression>? localSuppressions = null;
        if (configuredSuppressions is { Count: > 0 })
        {
            var list = new List<PortalLocalSuppression>();
            foreach (var r in configuredSuppressions)
            {
                // Never echo portal-fetched suppressions back to the portal.
                if (string.Equals(r.Author?.Trim(), "tromba-portal", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var target = r.Id.Trim();
                var reason = r.Reason.Trim();
                if (target.Length == 0 || target == "*" || reason.Length == 0) continue;

                if (!DateOnly.TryParseExact(r.Expires.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var expDate))
                {
                    continue;
                }

                var expiresAt = new DateTimeOffset(expDate.Year, expDate.Month, expDate.Day, 23, 59, 59, TimeSpan.Zero);
                if (expiresAt <= scannedAt) continue;

                list.Add(new PortalLocalSuppression(
                    TargetType: "Cve",
                    TargetValue: target,
                    ReasonType: MapKindToReason(r.Kind),
                    Justification: reason,
                    ExpiresAt: expiresAt,
                    Author: string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim()));
            }

            if (list.Count > 0)
            {
                localSuppressions = list;
            }
        }

        return new PortalScanUploadRequest(
            ProjectSlug: context.ProjectSlug,
            ProjectName: context.ProjectName,
            DefaultBranch: context.DefaultBranch,
            RepositoryUrl: context.RepositoryUrl,
            Branch: context.Branch,
            CommitSha: context.CommitSha,
            Source: "CI",
            ScannedAt: scannedAt,
            Packages: packages,
            Findings: findingMap.Values.ToList(),
            LocalSuppressions: localSuppressions);
    }

    public static async Task<PortalScanUploadResult> PushScanAsync(
        PortalContext context,
        PortalScanUploadRequest payload,
        HttpClient http,
        TimeSpan timeout,
        Action<string> verbose,
        CancellationToken ct)
    {
        try
        {
            var uri = new Uri(context.BaseUri, "api/v1/scans");
            var json = JsonSerializer.Serialize(payload, PortalJsonContext.Default.PortalScanUploadRequest);

            using var req = new HttpRequestMessage(HttpMethod.Post, uri)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation(ApiKeyHeader, context.ApiKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            using var resp = await http.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);

            if (!resp.IsSuccessStatusCode)
            {
                return new PortalScanUploadResult(
                    Response: null,
                    Degraded: true,
                    Warning: $"portal scan upload failed (HTTP {(int)resp.StatusCode} {resp.StatusCode}); continuing in degraded fallback mode (local scan results unaffected)");
            }

            var parsed = string.IsNullOrWhiteSpace(body)
                ? null
                : JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalScanUploadResponse);
            verbose($"uploaded scan to portal (project={context.ProjectSlug}, branch={context.Branch}, defaultBranch={context.DefaultBranch}, baselineUpdated={parsed?.DefaultBranchUpdated}, packages={payload.Packages.Count}, findings={payload.Findings.Count}, scanId={parsed?.ScanId})");
            return new PortalScanUploadResult(parsed, Degraded: false, Warning: null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            var reason = ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message;
            return new PortalScanUploadResult(
                Response: null,
                Degraded: true,
                Warning: $"portal unreachable during scan upload ({reason}); continuing in degraded fallback mode (local scan results unaffected)");
        }
    }

    private static async Task<(HttpStatusCode Status, string Body)> GetWithApiKeyAsync(
        HttpClient http,
        Uri uri,
        string apiKey,
        TimeSpan timeout,
        CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.TryAddWithoutValidation(ApiKeyHeader, apiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        using var resp = await http.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
        return (resp.StatusCode, body);
    }

    private static PortalPolicyFetchResult TryFallbackToCache(DiskCache? cache, string cacheKey, string baseWarning)
    {
        if (cache is not null && cache.TryGet(CacheNamespace, cacheKey, PortalJsonContext.Default.PortalEffectivePolicy, out var cachedPolicy))
        {
            return new PortalPolicyFetchResult(
                cachedPolicy,
                Degraded: true,
                FromCache: true,
                Warning: $"{baseWarning} (using cached portal policy)");
        }

        return new PortalPolicyFetchResult(null, Degraded: true, FromCache: false, Warning: baseWarning);
    }

    /// <summary>
    /// The finding-level rollup only (reachable &gt; package-reachable &gt; unknown &gt; unreachable). Per-location verdicts stay in
    /// the local report, since the portal has no locations. Null unless the scan ran with <c>--reachability</c>.
    /// </summary>
    internal static PortalReachability? ToPortalReachability(ReachabilityInfo? info)
    {
        if (info is null || string.IsNullOrWhiteSpace(info.Status)) return null;

        return new PortalReachability(
            info.Status,
            string.IsNullOrWhiteSpace(info.Level) ? null : info.Level,
            info.Symbols is { Count: > 0 } ? [.. info.Symbols] : null,
            info.Evidence is { Count: > 0 } ? [.. info.Evidence] : null,
            string.IsNullOrWhiteSpace(info.Reason) ? null : info.Reason);
    }

    /// <summary>
    /// Most reachable wins. A side with no verdict counts as unknown, so combining can never make a finding look safer
    /// than the more reachable of its two sources (same rule the portal applies to duplicate findings in one upload).
    /// </summary>
    internal static PortalReachability? MergeReachability(PortalReachability? a, PortalReachability? b)
    {
        if (a is null && b is null) return null;

        a ??= new PortalReachability(ReachabilityStatuses.Unknown);
        b ??= new PortalReachability(ReachabilityStatuses.Unknown);
        return ReachabilityStatuses.Rank(b.Status) > ReachabilityStatuses.Rank(a.Status) ? b : a;
    }

    private static string SelectExternalId(FindingAdvisory advisory)
    {
        var cve = advisory.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));
        return !string.IsNullOrWhiteSpace(cve) ? cve.Trim() : advisory.Id.Trim();
    }

    private static string MapSeverity(string? normalized) => normalized?.ToLowerInvariant() switch
    {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Unknown",
    };

    private static string MapReasonToKind(string? reasonType) => reasonType?.ToLowerInvariant() switch
    {
        "falsepositive" => "false-positive",
        "notexploitable" => "not-affected",
        "mitigated" => "mitigated",
        _ => "risk-accepted",
    };

    private static string MapKindToReason(string? kind) => kind?.Trim().ToLowerInvariant() switch
    {
        "false-positive" => "FalsePositive",
        "not-affected" => "NotExploitable",
        "mitigated" => "Mitigated",
        _ => "Temporary",
    };
}
