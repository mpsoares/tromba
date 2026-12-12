using Tromba.Engine;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Render;

public sealed record ActionAdvisory(string Id, string? Cve, string? Url, string Severity, double? RawScore, bool KnownExploited, double? EpssScore, string Summary);

public sealed record ActionProject(string ProjectPath, IReadOnlyList<string> Contexts, bool IsTestProject);

/// <summary>How a package is remediated. Orthogonal to the size of the version change (<see cref="ActionItem.UpgradeType"/>).</summary>
public static class FixKinds
{
    /// <summary>Direct dependency with a published fix: bump the reference.</summary>
    public const string Upgrade = "upgrade";
    /// <summary>Transitive dependency with a published fix: upgrade the parent or pin/override the package.</summary>
    public const string Pin = "pin";
    /// <summary>No published fixed version.</summary>
    public const string NoFix = "no-fix";
}

/// <summary>One developer-assignable package remediation task.</summary>
public sealed class ActionItem
{
    /// <summary>1-based position in the risk-ordered queue (the whole plan, not per category).</summary>
    public required int Rank { get; init; }
    /// <summary>P0 (KEV or critical) | P1 (high) | P2 (medium) | P3.</summary>
    public required string Priority { get; init; }
    /// <summary><see cref="FixKinds"/>: upgrade | pin | no-fix.</summary>
    public required string FixKind { get; init; }
    public required PackageGroup Group { get; init; }
    /// <summary>patch | minor | major | upgrade | none.</summary>
    public required string UpgradeType { get; init; }
    /// <summary>Published fix reachable with a patch/minor change (same rule as <c>--quick-wins-only</c>).</summary>
    public bool IsQuickWin => Remediation.IsQuickWin(FixKind != FixKinds.NoFix, UpgradeType);
    public bool IsDev => Group.IsDev == true;
    public required IReadOnlyList<ActionAdvisory> TopAdvisories { get; init; }
    public required IReadOnlyList<ActionProject> ProdProjects { get; init; }
    public required IReadOnlyList<ActionProject> TestProjects { get; init; }
    public required IReadOnlyList<string> FixCommands { get; init; }
    public required string Guidance { get; init; }

    /// <summary>Short human tag, e.g. "patch upgrade", "minor pin", "major upgrade", "no fix".</summary>
    public string FixLabel => FixKind == FixKinds.NoFix ? "no fix" : $"{UpgradeType} {FixKind}";
}

/// <summary>
/// Remediation queue: every affected package once, ordered by risk (KEV, severity, CVSS, EPSS, advisory count). The order is
/// the work order; quick-win / major / transitive / no-fix are tags and counts, never separate sections.
/// </summary>
public sealed class ActionPlan
{
    public List<ActionItem> Items { get; } = [];
    public int TotalPackages => Items.Count;
    public int QuickWins => Items.Count(i => i.IsQuickWin);
    public int MajorUpgrades => Items.Count(i => i.FixKind != FixKinds.NoFix && !i.IsQuickWin);
    public int NoFix => Items.Count(i => i.FixKind == FixKinds.NoFix);
    public int Pins => Items.Count(i => i.FixKind == FixKinds.Pin);
    public int ProdProjectCount { get; set; }
    public int TestProjectCount { get; set; }
    public required string VerifyCommand { get; init; }

    public IEnumerable<ActionItem> All => Items;

    /// <summary>Package groups ordered by remediation urgency (KEV, severity, CVSS, EPSS, advisory count).</summary>
    public static ActionPlan Build(AssessmentReport report)
    {
        var plan = new ActionPlan { VerifyCommand = VerifyCommandFor(report) };
        if (report.Findings.Count == 0)
        {
            return plan;
        }

        var groups = Grouping.ByPackage(report.Findings, "cvss")
            .Select((g, i) => (g, i))
            .OrderByDescending(x => x.g.HasKev)
            .ThenByDescending(x => Severities.Rank(x.g.MaxSeverity))
            .ThenByDescending(x => x.g.MaxRawScore ?? -1)
            .ThenByDescending(x => x.g.MaxEpss ?? -1)
            .ThenByDescending(x => x.g.AdvisoryCount)
            .ThenBy(x => x.i)
            .Select(x => x.g)
            .ToList();

        var prod = new HashSet<string>(StringComparer.Ordinal);
        var test = new HashSet<string>(StringComparer.Ordinal);
        foreach (var g in groups)
        {
            var item = BuildItem(g, plan.Items.Count + 1);
            prod.UnionWith(item.ProdProjects.Select(p => p.ProjectPath));
            test.UnionWith(item.TestProjects.Select(p => p.ProjectPath));
            plan.Items.Add(item);
        }

        plan.ProdProjectCount = prod.Count;
        plan.TestProjectCount = test.Count;
        return plan;
    }

    public static string PriorityTier(bool hasKev, string severity) =>
        hasKev || severity == Severities.Critical ? "P0" : severity switch { Severities.High => "P1", Severities.Medium => "P2", _ => "P3" };

    private static ActionItem BuildItem(PackageGroup g, int rank)
    {
        var upType = g.TargetFix is null ? "none" : SemVer.ClassifyUpgrade(g.ResolvedVersion, g.TargetFix) ?? "upgrade";
        var direct = g.Relationship == DependencyRelationships.Direct;
        var kind = g.TargetFix is null ? FixKinds.NoFix : direct ? FixKinds.Upgrade : FixKinds.Pin;

        var ctxs = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        var isTest = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var loc in g.Findings.SelectMany(f => f.Locations))
        {
            if (!ctxs.TryGetValue(loc.ProjectPath, out var set))
            {
                ctxs[loc.ProjectPath] = set = new SortedSet<string>(StringComparer.Ordinal);
            }

            if (loc.Context.Length > 0) set.Add(loc.Context);
            isTest[loc.ProjectPath] = loc.IsTestProject;
        }

        var projects = ctxs.Select(kv => new ActionProject(kv.Key, kv.Value.ToList(), isTest[kv.Key])).ToList();
        var prodProjects = projects.Where(p => !p.IsTestProject).ToList();
        var testProjects = projects.Where(p => p.IsTestProject).ToList();

        var top = g.Findings
            .OrderByDescending(f => f.ThreatIntel?.KnownExploited == true)
            .ThenByDescending(f => Severities.Rank(f.Severity.Normalized))
            .ThenByDescending(f => f.Severity.RawScore ?? -1)
            .ThenBy(f => f.Advisory.Id, StringComparer.Ordinal)
            .Take(3)
            .Select(f => new ActionAdvisory(
                f.Advisory.Id,
                f.Advisory.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                    ?? (f.Advisory.Id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) ? f.Advisory.Id : null),
                BestAdvisoryUrl(f.Advisory),
                f.Severity.Normalized,
                f.Severity.RawScore,
                f.ThreatIntel?.KnownExploited == true,
                f.ThreatIntel?.EpssScore,
                TerminalText.Sanitize(f.Advisory.Summary)))
            .ToList();

        var (cmds, guidance) = Commands(g, upType, prodProjects.Concat(testProjects).ToList());
        return new ActionItem
        {
            Rank = rank,
            Priority = PriorityTier(g.HasKev, g.MaxSeverity),
            FixKind = kind,
            Group = g,
            UpgradeType = upType,
            TopAdvisories = top,
            ProdProjects = prodProjects,
            TestProjects = testProjects,
            FixCommands = cmds,
            Guidance = guidance,
        };
    }

    /// <summary>ADVISORY-typed reference, then any advisory/NVD page, then GHSA/OSV canonical pages; http(s) only.</summary>
    public static string? BestAdvisoryUrl(FindingAdvisory adv)
    {
        var refs = adv.References.Where(r => ReportText.SafeUrl(r.Url) is not null).ToList();
        var typed = refs.FirstOrDefault(r => string.Equals(r.Type, "ADVISORY", StringComparison.OrdinalIgnoreCase));
        if (typed is not null) return typed.Url.Trim();
        var page = refs.FirstOrDefault(r => r.Url.Contains("/advisories/", StringComparison.Ordinal) || r.Url.Contains("nvd.nist.gov/vuln/detail/", StringComparison.Ordinal));
        if (page is not null) return page.Url.Trim();
        var id = Uri.EscapeDataString(adv.Id);
        if (adv.Id.StartsWith("GHSA-", StringComparison.Ordinal)) return "https://github.com/advisories/" + id;
        if (adv.Id.Length > 0) return "https://osv.dev/vulnerability/" + id;
        return refs.FirstOrDefault()?.Url.Trim();
    }

    private static (IReadOnlyList<string>, string) Commands(PackageGroup g, string upType, List<ActionProject> projects)
    {
        var target = g.TargetFix;
        var name = TerminalText.Sanitize(g.Name);
        if (target is null)
        {
            return ([], "No published fixed version is listed by the advisory source. Evaluate whether the vulnerable code path is reachable, apply vendor mitigations, or replace the package.");
        }

        target = TerminalText.Sanitize(target);
        static string Q(string s) => TerminalText.Sanitize(s).Replace("\"", "", StringComparison.Ordinal);
        static string Dir(string projectPath)
        {
            var p = projectPath.Replace('\\', '/');
            var i = p.LastIndexOf('/');
            return i <= 0 ? "." : p[..i];
        }

        if (g.Ecosystem == Ecosystems.NuGet)
        {
            if (g.Relationship == DependencyRelationships.Transitive)
            {
                var cmds = new List<string>();
                if (projects.Count > 0) cmds.Add($"dotnet list \"{Q(projects[0].ProjectPath)}\" package --include-transitive");
                cmds.Add($"<PackageVersion Include=\"{name}\" Version=\"{target}\" />  <!-- if using Directory.Packages.props -->");
                return (cmds, $"Transitive NuGet dependency. Upgrade the parent package pulling in {name}, or add a direct pin/central PackageVersion >= {target} and re-run dotnet restore.");
            }

            var direct = projects.Count <= 3
                ? projects.Select(p => $"dotnet add \"{Q(p.ProjectPath)}\" package {name} --version {target}").ToList()
                :
                [
                    "# If using Central Package Management (Directory.Packages.props):",
                    $"<PackageVersion Include=\"{name}\" Version=\"{target}\" />",
                    $"# Or update affected .csproj files ({projects.Count} projects) to Version=\"{target}\" and run: dotnet restore",
                ];
            var guidance = $"Direct NuGet {upType} upgrade ({g.ResolvedVersion} -> {target}).";
            return (direct, upType == "major" ? guidance + " Review release notes for breaking API changes before merging." : guidance);
        }

        var spec = g.LocalAlias is { Length: > 0 } alias ? $"{TerminalText.Sanitize(alias)}@npm:{name}@{target}" : $"{name}@{target}";
        if (g.Relationship == DependencyRelationships.Transitive)
        {
            var dir = projects.Count > 0 ? Dir(projects[0].ProjectPath) : ".";
            return (
            [
                $"cd \"{Q(dir)}\" && npm update {name}",
                $"// Or pin in package.json \"overrides\": {{ \"{name}\": \">={target}\" }} then run: npm install",
            ], $"Transitive npm dependency. Update parent dependency or add an npm override >= {target} and regenerate package-lock.json.");
        }

        var flag = g.IsDev == true ? " --save-dev" : "";
        var npm = projects.Take(3).Select(p => Dir(p.ProjectPath) is "." ? $"npm install{flag} {spec}" : $"npm --prefix \"{Q(Dir(p.ProjectPath))}\" install{flag} {spec}").ToList();
        var npmGuidance = $"Direct npm {upType} upgrade ({g.ResolvedVersion} -> {target}).";
        return (npm, upType == "major" ? npmGuidance + " Review changelog for breaking changes before merging." : npmGuidance);
    }

    private static string VerifyCommandFor(AssessmentReport r)
    {
        var o = r.Metadata.EffectiveOptions;
        var parts = new List<string> { ToolInfo.Name + " scan", $"\"{TerminalText.Sanitize(r.Metadata.TargetPath).Replace("\"", "", StringComparison.Ordinal)}\"" };
        if (o.MinSeverity is { Length: > 0 } ms)
        {
            parts.Add("--min-severity");
            parts.Add(ms);
        }
        else if (o.FailOn is { Length: > 0 } fo && fo != "none")
        {
            parts.Add("--fail-on");
            parts.Add(fo);
        }

        if (o.ProdOnly) parts.Add("--prod-only");
        if (o.ExcludeTestProjects) parts.Add("--exclude-test-projects");
        parts.Add("--no-tui");
        return string.Join(' ', parts);
    }
}
