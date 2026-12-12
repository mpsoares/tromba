using System.Globalization;
using System.Text;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

public sealed class MarkdownOptions
{
    public string GroupBy { get; init; } = "finding";
    public string View { get; init; } = "compact";
    public string Sort { get; init; } = "cvss";
    public int Limit { get; init; }
}

/// <summary>PR-friendly GitHub / Azure DevOps Markdown (<c>markdown</c>) and the remediation checklist (<c>action-md</c>).</summary>
public static class MarkdownRenderer
{
    private static StringBuilder L(this StringBuilder b, string s = "") => b.Append(s).Append('\n');

    public static string Render(AssessmentReport r, MarkdownOptions o)
    {
        var b = new StringBuilder();
        var m = r.Metadata;
        b.L($"# {ToolInfo.Name} Vulnerability Report").L();
        b.L($"- **Target:** `{MdCode(m.TargetPath)}`");
        b.L($"- **Tool:** `{ToolInfo.Name} {MdCode(m.ToolVersion)}` (report schema `{MdCode(m.SchemaVersion)}`)");
        b.L($"- **Timestamp (UTC):** `{MdCode(m.ScanTimestamp)}`");
        b.L($"- **Advisory Source:** {Md(m.AdvisorySource)}");
        if (m.EnrichmentSources is { Count: > 0 } es) b.L($"- **Threat Intel Enrichment:** {Md(string.Join(", ", es))}");
        b.L($"- **Assessment Status:** `{r.AssessmentStatus}` | **Policy Status:** `{r.PolicyStatus}` (`--fail-on {MdCode(m.EffectiveOptions.FailOn)}`)");
        if (r.BaselineSummary is { } bs)
        {
            b.L($"- **Baseline Diff (`{MdCode(bs.BaselinePath)}`):** New: `{bs.NewCount}` | Existing: `{bs.ExistingCount}` | Resolved: `{bs.ResolvedCount}`" + (bs.NewlyKevCount > 0 ? $" | Newly KEV: `{bs.NewlyKevCount}`" : ""));
        }

        var c = r.Coverage;
        var eligible = Eligible(c);
        b.L($"- **Coverage:** `{c.Assessed}/{eligible}` eligible projects assessed (`{F1(c.CoveragePercent)}%`) — Unassessed: `{c.Unassessed}`, Unsupported: `{c.Unsupported}`, Failed: `{c.Failed}`, Excluded: `{c.Excluded}`").L();
        if (eligible > 0 && c.Assessed < eligible)
        {
            var hint = c.Unassessed > 0 && !m.EffectiveOptions.AllowRestore
                ? " Run `dotnet restore` (or `--allow-restore`) / `npm install --package-lock-only` for full coverage."
                : "";
            b.L($"> **Warning:** {c.Assessed} of {eligible} eligible projects assessed ({F1(c.CoveragePercent)}%) — {CoverageGaps(c)}.{hint}").L();
        }

        var mt = r.Metrics;
        var s = mt.BySeverity;
        b.L("## Summary").L();
        b.L("| Critical | High | Medium | Low | Unknown | Unique Advisories | Affected Packages | Prod | Dev-only | Fixable | CISA KEV |");
        b.L("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        b.L($"| {s.Critical} | {s.High} | {s.Medium} | {s.Low} | {s.Unknown} | {mt.UniqueAdvisories} | {mt.AffectedPackageVersions} | {mt.ProdFindings} | {mt.DevOnlyFindings} | {mt.FixableFindings} | {mt.KnownExploitedFindings} |").L();
        if (mt.FilteredOutFindings > 0)
        {
            b.L($"_Showing **{mt.DisplayedFindings}** of **{mt.TotalFindings}** findings ({mt.FilteredOutFindings} filtered out by active filters)._").L();
        }

        b.L("## Findings").L();
        if (r.Findings.Count == 0)
        {
            b.L(mt.TotalFindings > 0 && mt.FilteredOutFindings > 0
                ? $"No findings matched the active filters ({mt.FilteredOutFindings} findings were filtered out)."
                : $"No known vulnerabilities found within scanned scope (`{c.Assessed}` assessed inventories) using {Md(m.AdvisorySource)} as of `{MdCode(m.ScanTimestamp)}`.").L();
        }
        else if (o.GroupBy == "package" || o.View == "summary")
        {
            var groups = Grouping.ByPackage(r.Findings, o.Sort);
            b.L("| Max Severity | Ecosystem | Package | Version | Context | Advisories | Recommended Target Fix | Projects |");
            b.L("| --- | --- | --- | --- | --- | --- | --- | ---: |");
            foreach (var g in o.Limit > 0 ? groups.Take(o.Limit) : groups)
            {
                var sev = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? $" ({F1(rs)})" : "")
                          + (g.HasKev ? " `KEV`" : "") + (g.MaxEpss is { } e ? $" (EPSS {Pct1(e)})" : "")
                          + (g.BaselineStatus is { } st ? $" `{Upper(st)}`" : "");
                var fix = g.TargetFix is null ? "none listed" : $"`>= {MdCode(g.TargetFix)}`";
                var ctx = $"`{ContextBadge(g.Relationship, g.IsDev, g.IsOptional)}`"
                          + (g.DependencyPath is { Count: > 0 } dp ? $"<br>Introduced by: `{MdCode(string.Join(" -> ", dp))}`" : "");
                b.L($"| **{sev}** | {Md(g.Ecosystem)} | `{MdCode(g.Name)}` | `{MdCode(g.ResolvedVersion)}` | {ctx} | {g.AdvisoryCount} ({Chips(g.Counts)}) | {fix} | {g.Projects.Count} |");
            }

            b.L();
        }
        else
        {
            b.L("| Severity | Ecosystem | Package | Version | Context | Advisory | Recommended Fix | Summary |");
            b.L("| --- | --- | --- | --- | --- | --- | --- | --- |");
            foreach (var f in o.Limit > 0 ? r.Findings.Take(o.Limit) : r.Findings)
            {
                var sev = Upper(f.Severity.Normalized) + (f.Severity.RawScore is { } rs ? $" ({F1(rs)})" : "")
                          + (f.ThreatIntel?.KnownExploited == true ? " `KEV`" : "") + (f.ThreatIntel?.EpssScore is { } e ? $" (EPSS {Pct1(e)})" : "")
                          + (f.BaselineStatus is { } st ? $" `{Upper(st)}`" : "");
                var fix = f.RecommendedFix is null ? "none listed" : $"`{MdCode(f.RecommendedFix)}`";
                var summary = Md(Truncate(TerminalText.Sanitize(f.Advisory.Summary), 100));
                if (f.DependencyPath is { Count: > 0 } dp)
                {
                    var chain = $"Introduced by: `{MdCode(string.Join(" -> ", dp))}`";
                    summary = summary.Length > 0 ? summary + "<br>" + chain : chain;
                }

                b.L($"| **{sev}** | {Md(f.Package.Ecosystem)} | `{MdCode(f.Package.Name)}` | `{MdCode(f.Package.ResolvedVersion)}` | `{ContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)}` | `{MdCode(f.Advisory.Id)}` | {fix} | {summary} |");
            }

            b.L();
        }

        if (c.Items.Count > 0)
        {
            b.L($"<details>\n<summary>Coverage Details ({c.Items.Count} discovered items)</summary>\n");
            b.L("| Status | Ecosystem | Project | Reason |\n| --- | --- | --- | --- |");
            foreach (var i in c.Items)
            {
                b.L($"| `{MdCode(i.Status)}` | {Md(i.Ecosystem)} | `{MdCode(i.ProjectPath)}` | {Md(i.Reason)} |");
            }

            b.L("\n</details>\n");
        }

        if (m.AssessedFiles.Count > 0)
        {
            b.L($"<details>\n<summary>Assessed Inventories ({m.AssessedFiles.Count})</summary>\n");
            b.L("| Kind | Inventory | SHA-256 |\n| --- | --- | --- |");
            foreach (var f in m.AssessedFiles)
            {
                b.L($"| {Md(f.Kind)} | `{MdCode(f.Path)}` | `{MdCode(f.Sha256)}` |");
            }

            b.L("\n</details>\n");
        }

        Licenses(b, r, table: true);
        Suppressions(b, r, table: true);
        Exclusions(b, r);
        if (r.OperationalErrors.Count > 0)
        {
            b.L("## Operational Errors").L();
            foreach (var e in r.OperationalErrors)
            {
                b.L($"- `[{MdCode(e.Code)}]` (`{MdCode(e.Scope)}`): {Md(e.Message)}");
            }

            b.L();
        }

        b.L("---").L().L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
        return b.ToString();
    }

    public static string RenderAction(AssessmentReport r)
    {
        var plan = ActionPlan.Build(r);
        var b = new StringBuilder();
        var m = r.Metadata;
        var title = ScopeTitle(m.TargetPath);
        b.L(title.Length > 0 ? $"# Security Remediation Plan — {Md(title)}" : "# Security Remediation Plan").L();
        b.L($"- **Scope:** `{MdCode(m.TargetPath)}`");
        b.Append(CultureInfo.InvariantCulture, $"- **Scanned (UTC):** `{MdCode(m.ScanTimestamp)}` | **Source:** {Md(m.AdvisorySource)}");
        if (m.EnrichmentSources is { Count: > 0 } es) b.Append(" + ").Append(Md(string.Join(", ", es)));
        b.L();
        var c = r.Coverage;
        var eligible = Eligible(c);
        b.Append(CultureInfo.InvariantCulture, $"- **Coverage:** `{c.Assessed}/{eligible}` projects assessed (`{F1(c.CoveragePercent)}%`)");
        if (c.Assessed < eligible) b.Append(" — _").Append(CoverageGaps(c)).Append('_');
        b.L();
        b.L($"- **Action Summary:** `{plan.TotalPackages}` packages to address (`{plan.QuickWins.Count}` Quick Wins [Patch/Minor], `{plan.MajorUpgrades.Count}` Major Upgrades, `{plan.TransitiveOrUnfixable.Count}` Transitive/Unfixable) across `{plan.ProdProjectCount}` prod and `{plan.TestProjectCount}` test projects");
        if (r.BaselineSummary is { } bs)
        {
            b.L($"- **Baseline Diff (`{MdCode(bs.BaselinePath)}`):** `{bs.NewCount}` new, `{bs.ExistingCount}` existing, `{bs.ResolvedCount}` resolved");
        }

        b.L();
        if (r.Findings.Count == 0)
        {
            b.L("**No actionable vulnerabilities matched the selected scope and filters.**").L();
            Licenses(b, r, table: false);
            Suppressions(b, r, table: false);
            Errors(b, r);
            b.L("---").L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
            return b.ToString();
        }

        var s = r.Metrics.BySeverity;
        b.L("| Priority | Critical | High | Medium | Low | CISA KEV | Quick Wins | Major Upgrades | Transitive/Unfixable |");
        b.L("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        b.L($"| Findings / Pkgs | {s.Critical} | {s.High} | {s.Medium} | {s.Low} | {r.Metrics.KnownExploitedFindings} | {plan.QuickWins.Count} pkgs | {plan.MajorUpgrades.Count} pkgs | {plan.TransitiveOrUnfixable.Count} pkgs |").L();

        void Bucket(string heading, List<ActionItem> items)
        {
            if (items.Count == 0) return;
            b.L(heading).L();
            foreach (var i in items) Item(b, i);
        }

        Bucket("## 1. Quick Wins — Direct Patch & Minor Upgrades (Low Breaking Risk)", plan.QuickWins);
        Bucket("## 2. Planned Upgrades — Direct Major Version Jumps (Review Breaking Changes)", plan.MajorUpgrades);
        Bucket("## 3. Transitive Dependencies & Unfixable Advisories", plan.TransitiveOrUnfixable);

        b.L("## Definition of Done").L();
        b.L("- [ ] Update package versions and regenerate lockfiles/assets (`dotnet restore` / `npm install`)");
        b.L("- [ ] Build and verify automated unit/integration tests pass");
        b.L("- [ ] Re-run verification and confirm policy passes (exit code `0`):").L();
        b.L($"```powershell\n{Fence(plan.VerifyCommand)}\n```").L();

        Licenses(b, r, table: false);
        Suppressions(b, r, table: false);
        Errors(b, r);
        b.L("---").L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
        return b.ToString();
    }

    private static string Fence(string s) => s.Replace("```", "'''", StringComparison.Ordinal);

    private static void Item(StringBuilder b, ActionItem i)
    {
        var g = i.Group;
        var sev = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? " " + F1(rs) : "") + (g.HasKev ? " · CISA KEV" : "")
                  + (g.MaxEpss is { } e ? $" · EPSS {Pct0(e)}" : "") + (g.BaselineStatus is { } st ? " · " + Upper(st) : "");
        var target = g.TargetFix is null ? "no published fix" : $"`>= {MdCode(g.TargetFix)}` ({Upper(i.UpgradeType)})";
        var role = g.Relationship + (i.IsDev ? ", dev" : "");
        b.L($"### [{i.Priority} · {sev}] `{MdCode(g.Name)}` `{MdCode(g.ResolvedVersion)}` → {target}").L();
        b.L($"- **Ecosystem / Scope:** {Md(g.Ecosystem)} ({role}) — **{g.AdvisoryCount} advisories** ({Chips(g.Counts)})");
        if (g.DependencyPath is { Count: > 0 } dp) b.L($"- **Introduced By:** `{MdCode(string.Join(" -> ", dp))}`");
        if (i.Guidance.Length > 0) b.L($"- **Action:** {Md(i.Guidance)}");
        if (i.TopAdvisories.Count > 0)
        {
            b.L("- **Key Advisories:**");
            foreach (var a in i.TopAdvisories)
            {
                var label = a.Cve is { } cve && cve != a.Id ? $"{a.Id} / {cve}" : a.Id;
                var link = a.Url is { } u ? $"[`{MdCode(label)}`]({u})" : $"`{MdCode(label)}`";
                var extra = Upper(a.Severity) + (a.RawScore is { } s ? " " + F1(s) : "") + (a.KnownExploited ? ", KEV" : "");
                b.L($"  - {link} ({extra}) — {Md(Truncate(a.Summary.Length > 0 ? a.Summary : "See advisory link for details", 140))}");
            }

            if (g.AdvisoryCount > i.TopAdvisories.Count)
            {
                b.L($"  - _...and {g.AdvisoryCount - i.TopAdvisories.Count} additional advisories resolved by this upgrade_");
            }
        }

        b.L($"- **Affected Projects ({i.ProdProjects.Count + i.TestProjects.Count} total: {i.ProdProjects.Count} prod, {i.TestProjects.Count} test):**");
        Projects(b, i.ProdProjects, isTest: false, 20);
        Projects(b, i.TestProjects, isTest: true, 10);
        if (i.FixCommands.Count > 0)
        {
            b.L("- **Suggested Fix:**").L().L("```powershell");
            foreach (var cmd in i.FixCommands) b.L(Fence(cmd));
            b.L("```");
        }

        b.L();
    }

    private static void Projects(StringBuilder b, IReadOnlyList<ActionProject> projects, bool isTest, int max)
    {
        foreach (var p in projects.Take(max))
        {
            var ctx = p.Contexts.Count > 0 && !(p.Contexts.Count == 1 && p.Contexts[0] == ".") ? $" `[{MdCode(string.Join(", ", p.Contexts))}]`" : "";
            b.L($"  - [ ] `{MdCode(p.ProjectPath)}`{ctx}{(isTest ? " _(test)_" : "")}");
        }

        if (projects.Count > max) b.L($"  - _...and {projects.Count - max} more {(isTest ? "test" : "production")} project(s)_");
    }

    private static void Licenses(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.Licenses is not { } lic) return;
        var t = lic.ByTier;
        var viol = lic.PolicyViolations ?? [];
        b.L($"## License Inventory ({lic.TotalPackages} packages)").L();
        if (table)
        {
            b.L("| Permissive | Weak-Copyleft | Strong-Copyleft | Unknown | Policy Violations |\n| ---: | ---: | ---: | ---: | ---: |");
            b.L($"| {t.Permissive} | {t.WeakCopyleft} | {t.StrongCopyleft} | {t.Unknown} | {viol.Count} |").L();
            if (viol.Count > 0)
            {
                b.L("| Tier | Ecosystem | Package | Version | License | Rule | Reason |\n| --- | --- | --- | --- | --- | --- | --- |");
                foreach (var v in viol) b.L($"| **{Upper(v.Tier)}** | {Md(v.Ecosystem)} | `{MdCode(v.Package)}` | `{MdCode(v.ResolvedVersion)}` | `{MdCode(v.License)}` | `{MdCode(v.Rule)}` | {Md(v.Reason)} |");
                b.L();
            }

            ExpiredLicenseExceptions(b, lic);
            return;
        }

        b.L($"- Permissive: `{t.Permissive}` | Weak-Copyleft: `{t.WeakCopyleft}` | Strong-Copyleft: `{t.StrongCopyleft}` | Unknown: `{t.Unknown}`");
        if (viol.Count > 0)
        {
            b.L($"- **License Policy Violations ({viol.Count}):**");
            foreach (var v in viol) b.L($"  - [{Upper(v.Tier)}] `{MdCode(v.Package)}@{MdCode(v.ResolvedVersion)}` ({Md(v.Ecosystem)}) — `{MdCode(v.License)}`: {Md(v.Reason)}");
        }

        b.L();
        ExpiredLicenseExceptions(b, lic);
    }

    private static void ExpiredLicenseExceptions(StringBuilder b, LicenseSummary lic)
    {
        if (lic.ExpiredExceptions is not { Count: > 0 } exp) return;
        b.L($"**Expired license exceptions ({exp.Count}):**").L();
        foreach (var x in exp) b.L($"- **Expired {Md(x.Expires)}** `{MdCode(x.Package)}`{(x.Reason is null ? "" : " — " + Md(x.Reason))}{(x.Author is null ? "" : $" _(author: {Md(x.Author)})_")}");
        b.L();
    }

    private static void Suppressions(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            b.L($"## Suppressed Findings ({sup.Count})").L();
            if (table) b.L("| Advisory | Package | Version | Reason | Author | Expires |\n| --- | --- | --- | --- | --- | --- |");
            foreach (var x in sup)
            {
                var f = x.Finding;
                b.L(table
                    ? $"| `{MdCode(f.Advisory.Id)}` | `{MdCode(f.Package.Name)}` | `{MdCode(f.Package.ResolvedVersion)}` | {Md(x.Reason)} | {Md(x.Author)} | `{MdCode(x.Expires)}` |"
                    : $"- `{MdCode(f.Advisory.Id)}` on `{MdCode(f.Package.Name)}@{MdCode(f.Package.ResolvedVersion)}` — {Md(x.Reason)} _(expires `{MdCode(x.Expires)}`{(x.Author is null ? "" : ", author: " + Md(x.Author))})_");
            }

            b.L();
        }

        if (r.ExpiredSuppressions is { Count: > 0 } exp)
        {
            b.L($"## Expired Suppressions Warning ({exp.Count})").L();
            foreach (var x in exp) b.L($"- **Expired {Md(x.Expires)}** (`{MdCode(x.Id)}`): {Md(x.Message)}");
            b.L();
        }
    }

    private static void Exclusions(StringBuilder b, AssessmentReport r)
    {
        var c = r.Coverage;
        if (c.ExcludedPackages.Count == 0 && c.ExcludedAdvisories.Count == 0) return;
        b.L("## Exclusions").L();
        if (c.ExcludedAdvisories.Count > 0) b.L($"- **Excluded advisories ({c.ExcludedAdvisories.Count}):** {string.Join(", ", c.ExcludedAdvisories.Select(a => $"`{MdCode(a)}`"))}");
        if (c.ExcludedPackages.Count > 0)
        {
            b.L($"- **Excluded packages ({c.ExcludedPackages.Count} occurrences):**");
            foreach (var p in c.ExcludedPackages.Take(50))
            {
                b.L($"  - `{MdCode(p.Ecosystem)}:{MdCode(p.Name)}@{MdCode(p.ResolvedVersion)}` in `{MdCode(p.ProjectPath)}` (rule `{MdCode(p.Pattern)}`)");
            }

            if (c.ExcludedPackages.Count > 50) b.L($"  - _...and {c.ExcludedPackages.Count - 50} more_");
        }

        b.L();
    }

    private static void Errors(StringBuilder b, AssessmentReport r)
    {
        if (r.OperationalErrors.Count == 0) return;
        b.L("## Operational Warnings").L();
        foreach (var e in r.OperationalErrors) b.L($"- `[{MdCode(e.Code)}]` {Md(e.Message)}");
        b.L();
    }
}
