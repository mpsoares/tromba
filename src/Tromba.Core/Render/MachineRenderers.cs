using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Render;

internal static class JsonOut
{
    public static string Write(Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            body(w);
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    public static void Strings(this Utf8JsonWriter w, string name, IEnumerable<string> values)
    {
        w.WriteStartArray(name);
        foreach (var v in values) w.WriteStringValue(v);
        w.WriteEndArray();
    }
}

/// <summary>SARIF 2.1.0 for GitHub Code Scanning, Azure DevOps Advanced Security and IDE viewers.</summary>
public static class SarifRenderer
{
    /// <summary>
    /// Result location: the line a developer edits when manifests are readable (csproj PackageReference, or the
    /// Directory.Packages.props PackageVersion under Central Package Management, or the package.json dependency), then the
    /// committed lock-file entry for transitives, then the project file; without a locator, the inventory as before.
    /// </summary>
    internal static (string Uri, int Line) Where(Finding f, FindingLocation l, IManifestLocator? m)
    {
        var fallback = l.InventoryPath.Length > 0 ? l.InventoryPath : l.ProjectPath;
        if (m is null)
        {
            return (fallback, 0);
        }

        var eco = f.Package.Ecosystem;
        var name = l.LocalAlias is { Length: > 0 } alias && eco == Ecosystems.Npm ? alias : f.Package.Name;
        if (m.Declaration(l.ProjectPath, eco, name) is { } decl)
        {
            if (eco == Ecosystems.NuGet && !m.DeclaresVersion(l.ProjectPath, name) && m.CentralVersion(l.ProjectPath, name) is { } central)
            {
                return (central.Path, central.Line);
            }

            return (decl.Path, decl.Line);
        }

        if (l.InventoryPath.Length > 0 && m.LockEntry(l.InventoryPath, eco, f.Package.Name) is { } lockHit)
        {
            return (lockHit.Path, lockHit.Line);
        }

        return (l.ProjectPath.Length > 0 ? l.ProjectPath : fallback, 0);
    }

    internal static string LicenseRuleId(string rule) => $"{ToolInfo.Name}/license/{rule}";

    internal static string HealthRuleId(string kind) => $"{ToolInfo.Name}/health/{kind}";

    private static string HealthRuleText(string kind) => kind switch
    {
        HealthKinds.Deprecated => "Package version is deprecated by its publisher",
        HealthKinds.Unlisted => "Package version is unlisted or unpublished from its registry",
        HealthKinds.Abandoned => "Package has had no release for longer than the abandonment threshold",
        HealthKinds.Typosquat => "Package name closely imitates a popular package (possible typosquat)",
        _ => "Package health signal",
    };

    public static string Level(string severity) => severity switch
    {
        Severities.Critical or Severities.High => "error",
        Severities.Medium => "warning",
        _ => "note",
    };

    public static string DefaultSecuritySeverity(string severity) => severity switch
    {
        Severities.Critical => "9.0",
        Severities.High => "7.5",
        Severities.Medium => "5.0",
        Severities.Low => "2.5",
        _ => "0.0",
    };

    public static string Render(AssessmentReport r, IManifestLocator? manifests = null) => JsonOut.Write(w =>
    {
        var rules = new SortedDictionary<string, Finding>(StringComparer.Ordinal);
        foreach (var f in r.Findings)
        {
            rules.TryAdd(f.Advisory.Id, f);
        }

        var ruleIndex = rules.Keys.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => x.i, StringComparer.Ordinal);
        // License policy violations: one rule per policy rule kind, indexed after the advisory rules.
        var licViolations = r.Licenses?.PolicyViolations ?? [];
        var licRules = licViolations.Select(v => v.Rule).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var licRuleIndex = licRules.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => rules.Count + x.i, StringComparer.Ordinal);
        // Health signals (malicious ones are already advisory findings): one rule per kind, after the license rules.
        var healthSignals = (r.Health?.Signals ?? []).Where(h => h.Kind != HealthKinds.Malicious).ToList();
        var healthRules = HealthKinds.All.Where(k => healthSignals.Any(h => h.Kind == k)).ToList();
        var healthRuleIndex = healthRules.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => rules.Count + licRules.Count + x.i, StringComparer.Ordinal);
        w.WriteStartObject();
        w.WriteString("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        w.WriteString("version", "2.1.0");
        w.WriteStartArray("runs");
        w.WriteStartObject();

        w.WriteStartObject("tool");
        w.WriteStartObject("driver");
        w.WriteString("name", ToolInfo.Name);
        w.WriteString("version", r.Metadata.ToolVersion);
        w.WriteString("semanticVersion", r.Metadata.ToolVersion);
        w.WriteString("informationUri", "https://github.com/mpsoares/tromba");
        w.WriteStartArray("rules");
        foreach (var (id, f) in rules)
        {
            w.WriteStartObject();
            w.WriteString("id", id);
            w.WriteString("name", id);
            w.WriteStartObject("shortDescription");
            w.WriteString("text", TerminalText.Sanitize(f.Advisory.Summary) is { Length: > 0 } s ? s : "Vulnerability advisory " + id);
            w.WriteEndObject();
            if (ActionPlan.BestAdvisoryUrl(f.Advisory) is { } help) w.WriteString("helpUri", help);
            w.WriteStartObject("properties");
            w.Strings("tags", new[] { "security", f.Package.Ecosystem }.Concat(f.Advisory.Aliases));
            w.WriteString("precision", "high");
            w.WriteString("security-severity", f.Severity.RawScore is { } rs ? ReportText.F1(rs) : DefaultSecuritySeverity(f.Severity.Normalized));
            w.WriteString("normalized-severity", f.Severity.Normalized);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var lr in licRules)
        {
            w.WriteStartObject();
            w.WriteString("id", LicenseRuleId(lr));
            w.WriteString("name", lr == LicensePolicy.RuleDenyLicense ? "DeniedLicense" : "LicenseTierNotAllowed");
            w.WriteStartObject("shortDescription");
            w.WriteString("text", lr == LicensePolicy.RuleDenyLicense
                ? "Package license is listed in the license policy deny list"
                : "Package license tier is not allowed by the license policy (fail_on)");
            w.WriteEndObject();
            w.WriteStartObject("defaultConfiguration");
            w.WriteString("level", "error");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.Strings("tags", ["license", "compliance"]);
            w.WriteString("precision", "high");
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var hr in healthRules)
        {
            w.WriteStartObject();
            w.WriteString("id", HealthRuleId(hr));
            w.WriteString("name", "PackageHealth" + char.ToUpperInvariant(hr[0]) + hr[1..]);
            w.WriteStartObject("shortDescription");
            w.WriteString("text", HealthRuleText(hr));
            w.WriteEndObject();
            w.WriteStartObject("defaultConfiguration");
            w.WriteString("level", hr is HealthKinds.Abandoned ? "note" : "warning");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.Strings("tags", ["supply-chain", "package-health"]);
            w.WriteString("precision", hr == HealthKinds.Typosquat ? "medium" : "high");
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndObject();

        // Inventories as SARIF artifacts with their SHA-256 (evidence for what was assessed).
        w.WriteStartArray("artifacts");
        foreach (var a in r.Metadata.AssessedFiles)
        {
            w.WriteStartObject();
            w.WriteStartObject("location");
            w.WriteString("uri", a.Path);
            w.WriteEndObject();
            w.WriteStartObject("hashes");
            w.WriteString("sha-256", a.Sha256);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("results");
        foreach (var f in r.Findings)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", f.Advisory.Id);
            w.WriteNumber("ruleIndex", ruleIndex[f.Advisory.Id]);
            w.WriteString("level", Level(f.Severity.Normalized));
            var msg = $"{f.Package.Ecosystem} package {f.Package.Name}@{f.Package.ResolvedVersion} matches advisory {f.Advisory.Id} ({ReportText.Upper(f.Severity.Normalized)})";
            if (f.RecommendedFix is { } fix) msg += $". Recommended upgrade: >= {fix}.";
            if (TerminalText.Sanitize(f.Advisory.Summary) is { Length: > 0 } sum) msg += " " + sum;
            w.WriteStartObject("message");
            w.WriteString("text", msg);
            w.WriteEndObject();
            w.WriteStartArray("locations");
            var hits = f.Locations.Select(l => Where(f, l, manifests)).Distinct().ToList();
            if (hits.Any(h => h.Line > 0))
            {
                // A line-accurate location makes file-level fallbacks (e.g. a project that only inherits the package) noise.
                hits = hits.Where(h => h.Line > 0).ToList();
            }

            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaFinding/v1", $"{f.Advisory.Id}|{f.Package.Ecosystem}|{f.Package.Name}|{f.Package.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", f.Package.Ecosystem);
            w.WriteString("package", f.Package.Name);
            w.WriteString("resolvedVersion", f.Package.ResolvedVersion);
            w.WriteString("relationship", f.DependencyContext.Relationship);
            w.WriteBoolean("isFixable", f.IsFixable);
            if (f.RecommendedFix is { } rf) w.WriteString("recommendedFix", rf);
            if (f.DependencyContext.IsDev is { } dev) w.WriteBoolean("isDev", dev);
            if (f.ThreatIntel is { } ti)
            {
                w.WriteBoolean("knownExploited", ti.KnownExploited);
                if (ti.EpssScore is { } es) w.WriteNumber("epssScore", es);
                if (ti.EpssPercentile is { } ep) w.WriteNumber("epssPercentile", ep);
            }

            if (f.BaselineStatus is { } bs) w.WriteString("baselineStatus", bs);
            if (f.Reachability is { } ra)
            {
                w.WriteString("reachability", ra.Status);
                if (ra.Level is { } lvl) w.WriteString("reachabilityLevel", lvl);
                if (ra.Evidence is { Count: > 0 } ev) w.WriteString("reachabilityEvidence", ev[0]);
            }

            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var v in licViolations)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", LicenseRuleId(v.Rule));
            w.WriteNumber("ruleIndex", licRuleIndex[v.Rule]);
            w.WriteString("level", "error");
            w.WriteStartObject("message");
            w.WriteString("text", TerminalText.Sanitize($"{v.Ecosystem} package {v.Package}@{v.ResolvedVersion} is licensed {v.License} ({v.Tier}): {v.Reason}"));
            w.WriteEndObject();
            w.WriteStartArray("locations");
            // The project's own declaration line when the package is direct; otherwise the project file.
            var hits = (v.Projects ?? []).Select(p => manifests?.Declaration(p, v.Ecosystem, v.Package) is { } d ? (d.Path, d.Line) : (p, 0)).Distinct().ToList();
            if (hits.Any(h => h.Item2 > 0)) hits = hits.Where(h => h.Item2 > 0).ToList();
            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaLicense/v1", $"{v.Rule}|{v.Ecosystem}|{v.Package}|{v.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", v.Ecosystem);
            w.WriteString("package", v.Package);
            w.WriteString("resolvedVersion", v.ResolvedVersion);
            w.WriteString("license", v.License);
            w.WriteString("licenseTier", v.Tier);
            if (v.MatchedLicense is { } ml) w.WriteString("matchedLicense", ml);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var h in healthSignals)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", HealthRuleId(h.Kind));
            w.WriteNumber("ruleIndex", healthRuleIndex[h.Kind]);
            w.WriteString("level", h.Severity is Severities.Critical or Severities.High ? "error" : h.Severity == Severities.Medium ? "warning" : "note");
            w.WriteStartObject("message");
            w.WriteString("text", TerminalText.Sanitize($"{h.Ecosystem} package {h.Package}@{h.ResolvedVersion}: {h.Message}"));
            w.WriteEndObject();
            w.WriteStartArray("locations");
            var hits = h.Projects.Select(p => manifests?.Declaration(p, h.Ecosystem, h.Package) is { } d ? (d.Path, d.Line) : (p, 0)).Distinct().ToList();
            if (hits.Any(x => x.Item2 > 0)) hits = hits.Where(x => x.Item2 > 0).ToList();
            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaHealth/v1", $"{h.Kind}|{h.Ecosystem}|{h.Package}|{h.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", h.Ecosystem);
            w.WriteString("package", h.Package);
            w.WriteString("resolvedVersion", h.ResolvedVersion);
            if (h.Alternative is { } alt) w.WriteString("alternative", alt);
            if (h.SimilarTo is { } sim) w.WriteString("similarTo", sim);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("properties");
        w.WriteString("assessmentStatus", r.AssessmentStatus);
        w.WriteString("policyStatus", r.PolicyStatus);
        w.WriteString("scanTimestamp", r.Metadata.ScanTimestamp);
        w.WriteString("targetPath", r.Metadata.TargetPath);
        w.WriteString("advisorySource", r.Metadata.AdvisorySource);
        w.WriteNumber("coveragePercent", r.Coverage.CoveragePercent);
        w.WriteNumber("operationalErrors", r.OperationalErrors.Count);
        w.WriteEndObject();

        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();
    });
}

/// <summary>Deterministic RFC 4180 CSV (CRLF records, quoted when needed) with spreadsheet formula-injection neutralization.</summary>
public static class CsvRenderer
{
    public static string Render(AssessmentReport r)
    {
        var withLicenses = r.Licenses is not null;
        var withReach = r.Metrics.Reachability is not null;
        var header = new List<string>
        {
            "severity", "cvss_score", "ecosystem", "package", "version", "local_alias", "relationship", "is_dev", "is_optional",
            "advisory_id", "aliases", "recommended_fix", "is_fixable", "known_exploited", "epss_score", "epss_percentile", "locations", "summary",
        };
        if (withLicenses) header.AddRange(["license", "license_tier"]);
        if (withReach) header.AddRange(["reachability", "reachability_evidence"]);
        var sb = new StringBuilder();
        Row(sb, header);
        static string B(bool? v) => v is null ? "" : v.Value ? "true" : "false";
        static string P5(double? v) => v?.ToString("0.00000", CultureInfo.InvariantCulture) ?? "";
        foreach (var f in r.Findings)
        {
            var row = new List<string>
            {
                f.Severity.Normalized,
                f.Severity.RawScore is { } rs ? ReportText.F1(rs) : "",
                f.Package.Ecosystem,
                f.Package.Name,
                f.Package.ResolvedVersion,
                f.Package.LocalAlias ?? "",
                f.DependencyContext.Relationship,
                B(f.DependencyContext.IsDev),
                B(f.DependencyContext.IsOptional),
                f.Advisory.Id,
                string.Join(';', f.Advisory.Aliases),
                f.RecommendedFix ?? "",
                B(f.IsFixable),
                B(f.ThreatIntel?.KnownExploited ?? false),
                P5(f.ThreatIntel?.EpssScore),
                P5(f.ThreatIntel?.EpssPercentile),
                string.Join("; ", f.Locations.Select(l => $"{l.ProjectPath} [{l.Context}]")),
                TerminalText.Sanitize(f.Advisory.Summary),
            };
            if (withLicenses) row.AddRange([f.Package.License ?? "", f.Package.LicenseTier ?? ""]);
            if (withReach) row.AddRange([f.Reachability?.Status ?? "", TerminalText.Sanitize(string.Join(" | ", f.Reachability?.Evidence ?? []))]);
            Row(sb, row);
        }

        return sb.ToString();
    }

    private static void Row(StringBuilder sb, IReadOnlyList<string> fields)
    {
        for (var i = 0; i < fields.Count; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(Field(fields[i]));
        }

        sb.Append("\r\n");
    }

    /// <summary>
    /// Cells starting with = + - @ (or tab/CR) are prefixed with an apostrophe so spreadsheets never evaluate them.
    /// Exceptions: plain numbers, and npm scoped names (<c>@scope/name</c>), which cannot form a formula call.
    /// </summary>
    public static string Field(string value)
    {
        var v = value;
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r' && !IsNumber(v) && !IsNpmScopedName(v))
        {
            v = "'" + v;
        }

        return v.AsSpan().IndexOfAny(",\"\r\n") >= 0 || v.StartsWith(' ') || v.EndsWith(' ')
            ? "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : v;
    }

    private static bool IsNpmScopedName(string v)
    {
        var slash = v.IndexOf('/', StringComparison.Ordinal);
        return v[0] == '@' && slash > 1 && slash < v.Length - 1 && v.IndexOf('/', slash + 1) < 0
            && v.AsSpan(1).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyz0123456789-._~/") < 0;
    }

    private static bool IsNumber(string v) => double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
}

/// <summary>Deterministic CycloneDX 1.5 JSON SBOM of every resolved component (direct and transitive) with dependency edges.</summary>
public static class CycloneDxRenderer
{
    /// <summary>
    /// Name-based UUID URN from the SHA-256 of <paramref name="content"/>: deterministic and unique per BOM content. Version bits are
    /// set to 5 because the CycloneDX 1.5 schema only accepts versions 1-5 in <c>serialNumber</c> (hash is SHA-256, not SHA-1).
    /// </summary>
    internal static string ContentSerial(string content)
    {
        var h = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(content));
        h[6] = (byte)((h[6] & 0x0F) | 0x50); // version 5
        h[8] = (byte)((h[8] & 0x3F) | 0x80); // RFC 4122 variant
        var x = Convert.ToHexStringLower(h, 0, 16);
        return $"urn:uuid:{x[..8]}-{x[8..12]}-{x[12..16]}-{x[16..20]}-{x[20..32]}";
    }

    /// <summary>purl per the package-url spec: npm scopes as <c>%40scope</c> namespace; name/version percent-encoded.</summary>
    public static string Purl(string ecosystem, string name, string version)
    {
        static string E(string s) => Uri.EscapeDataString(s.Trim());
        var ver = E(version);
        var n = name.Trim();
        if (ecosystem == Ecosystems.NuGet)
        {
            return $"pkg:nuget/{E(n)}@{ver}";
        }

        if (ecosystem == Ecosystems.Npm)
        {
            var slash = n.IndexOf('/', StringComparison.Ordinal);
            if (n.StartsWith('@') && slash > 1 && slash < n.Length - 1)
            {
                return $"pkg:npm/%40{E(n[1..slash])}/{E(n[(slash + 1)..])}@{ver}";
            }

            return $"pkg:npm/{E(n)}@{ver}";
        }

        return $"pkg:generic/{E(n)}@{ver}";
    }

    private sealed class Agg
    {
        public required string Eco { get; init; }
        public required string Name { get; init; }
        public required string Version { get; init; }
        public bool Direct { get; set; }
        public bool AllOptional { get; set; } = true;
        public bool HasOptional { get; set; }
        public bool AllDev { get; set; } = true;
        public bool HasDev { get; set; }
        public string? License { get; set; }
        public string? Tier { get; set; }
        public SortedSet<string> Children { get; } = new(StringComparer.Ordinal);
    }

    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences)
    {
        var byRef = new SortedDictionary<string, Agg>(StringComparer.Ordinal);
        var lookup = new Dictionary<string, string>(StringComparer.Ordinal);
        string Key(string eco, string name, string ver) => eco + "|" + (eco == Ecosystems.NuGet ? name.ToLowerInvariant() : name) + "@" + ver.ToLowerInvariant();
        foreach (var o in occurrences)
        {
            var purl = Purl(o.Ecosystem, o.Name, o.ResolvedVersion);
            if (!byRef.TryGetValue(purl, out var a))
            {
                byRef[purl] = a = new Agg { Eco = o.Ecosystem, Name = o.Name, Version = o.ResolvedVersion };
            }

            a.Direct |= o.DependencyContext == DependencyRelationships.Direct;
            if (o.IsOptional is { } opt) { a.HasOptional = true; a.AllOptional &= opt; } else a.AllOptional = false;
            if (o.IsDev is { } dev) { a.HasDev = true; a.AllDev &= dev; } else a.AllDev = false;
            var lic = (o.License ?? o.RawLicense)?.Trim();
            if (a.License is null && !string.IsNullOrEmpty(lic)) a.License = lic;
            if (a.Tier is null && !string.IsNullOrEmpty(o.LicenseTier)) a.Tier = o.LicenseTier;
            lookup[Key(o.Ecosystem, o.Name, o.ResolvedVersion)] = purl;
            foreach (var d in o.Dependencies ?? []) a.Children.Add(d);
        }

        // License policy status per component, only when a license gate ran (fail_on tiers or deny list).
        var eff = r.Metadata.EffectiveOptions;
        var policyRan = r.Licenses is not null && (eff?.FailOnLicense is { Count: > 0 } || eff?.DenyLicenses is { Count: > 0 });
        var violationRule = new Dictionary<string, string>(StringComparer.Ordinal);
        var excepted = new HashSet<string>(StringComparer.Ordinal);
        if (policyRan)
        {
            foreach (var v in r.Licenses!.PolicyViolations ?? []) violationRule.TryAdd(Purl(v.Ecosystem, v.Package, v.ResolvedVersion), v.Rule);
            foreach (var p in r.Licenses.Packages.Where(p => p.Allowed)) excepted.Add(Purl(p.Ecosystem, p.Name, p.ResolvedVersion));
        }

        var healthByPurl = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var h in r.Health?.Signals ?? [])
        {
            var hp = Purl(h.Ecosystem, h.Package, h.ResolvedVersion);
            if (!healthByPurl.TryGetValue(hp, out var set)) healthByPurl[hp] = set = new HashSet<string>(StringComparer.Ordinal);
            set.Add(h.Kind);
        }

        var root = ReportText.ScopeTitle(r.Metadata.TargetPath) is { Length: > 0 } t ? t : "project";

        // serialNumber is optional in CycloneDX but required by SBOM consumers such as actions/attest. It is derived from the
        // BOM's own content (UUID-formatted SHA-256 of the serial-less document), so identical inputs keep byte-identical output.
        var unsigned = Write(null);
        return Write(ContentSerial(unsigned));

        string Write(string? serial) => JsonOut.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("$schema", "http://cyclonedx.org/schema/bom-1.5.schema.json");
            w.WriteString("bomFormat", "CycloneDX");
            w.WriteString("specVersion", "1.5");
            if (serial is not null) w.WriteString("serialNumber", serial);
            w.WriteNumber("version", 1);
            w.WriteStartObject("metadata");
            w.WriteString("timestamp", r.Metadata.ScanTimestamp);
            w.WriteStartObject("tools");
            w.WriteStartArray("components");
            w.WriteStartObject();
            w.WriteString("type", "application");
            w.WriteString("name", ToolInfo.Name);
            w.WriteString("version", r.Metadata.ToolVersion);
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteStartObject("component");
            w.WriteString("type", "application");
            w.WriteString("bom-ref", "root");
            w.WriteString("name", root);
            w.WriteEndObject();
            w.WriteEndObject();

            w.WriteStartArray("components");
            foreach (var (purl, a) in byRef)
            {
                w.WriteStartObject();
                w.WriteString("type", "library");
                w.WriteString("bom-ref", purl);
                w.WriteString("name", a.Name);
                w.WriteString("version", a.Version);
                w.WriteString("purl", purl);
                w.WriteString("scope", a.HasOptional && a.AllOptional ? "optional" : "required");
                WriteLicense(w, a.License);
                w.WriteStartArray("properties");
                Prop(w, ToolInfo.Name + ":ecosystem", a.Eco);
                Prop(w, ToolInfo.Name + ":relationship", a.Direct ? "direct" : "transitive");
                if (a.HasDev) Prop(w, ToolInfo.Name + ":dev", a.AllDev ? "true" : "false");
                if (a.Tier is not null) Prop(w, ToolInfo.Name + ":license-tier", a.Tier);
                if (healthByPurl.TryGetValue(purl, out var hk)) Prop(w, ToolInfo.Name + ":health", string.Join(",", HealthKinds.All.Where(hk.Contains)));
                if (policyRan)
                {
                    var hasRule = violationRule.TryGetValue(purl, out var rule);
                    Prop(w, ToolInfo.Name + ":license-policy", hasRule ? "violation" : excepted.Contains(purl) ? "excepted" : "compliant");
                    if (hasRule) Prop(w, ToolInfo.Name + ":license-policy-rule", rule!);
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();

            w.WriteStartArray("dependencies");
            w.WriteStartObject();
            w.WriteString("ref", "root");
            w.Strings("dependsOn", byRef.Where(kv => kv.Value.Direct).Select(kv => kv.Key));
            w.WriteEndObject();
            foreach (var (purl, a) in byRef)
            {
                var deps = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var child in a.Children)
                {
                    var at = child.LastIndexOf('@');
                    if (at <= 0 || at == child.Length - 1) continue;
                    if (lookup.TryGetValue(Key(a.Eco, child[..at], child[(at + 1)..]), out var cref) && cref != purl) deps.Add(cref);
                }

                w.WriteStartObject();
                w.WriteString("ref", purl);
                w.Strings("dependsOn", deps);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        });
    }

    private static void Prop(Utf8JsonWriter w, string name, string value)
    {
        w.WriteStartObject();
        w.WriteString("name", name);
        w.WriteString("value", value);
        w.WriteEndObject();
    }

    /// <summary>Known SPDX ids as <c>license.id</c>, SPDX expressions as <c>expression</c>, anything else as <c>license.name</c>; unknown omitted.</summary>
    private static void WriteLicense(Utf8JsonWriter w, string? license)
    {
        if (string.IsNullOrWhiteSpace(license) || license.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)) return;
        w.WriteStartArray("licenses");
        w.WriteStartObject();
        var isExpr = license.Contains(" OR ", StringComparison.OrdinalIgnoreCase) || license.Contains(" AND ", StringComparison.OrdinalIgnoreCase)
                     || license.Contains(" WITH ", StringComparison.OrdinalIgnoreCase) || license.StartsWith('(');
        if (isExpr)
        {
            w.WriteString("expression", license);
        }
        else
        {
            w.WriteStartObject("license");
            if (LicenseTiers.IsKnownSpdxId(license) || license.StartsWith("LicenseRef-", StringComparison.Ordinal) && !license.Contains(' ', StringComparison.Ordinal))
            {
                w.WriteString(license.StartsWith("LicenseRef-", StringComparison.Ordinal) ? "name" : "id", license);
            }
            else
            {
                w.WriteString("name", license);
            }

            w.WriteEndObject();
        }

        w.WriteEndObject();
        w.WriteEndArray();
    }
}
