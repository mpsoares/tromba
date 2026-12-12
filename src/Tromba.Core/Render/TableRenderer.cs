using System.Globalization;
using System.Text;
using Tromba.Model;

namespace Tromba.Render;

public sealed class TableOptions
{
    public bool UseColor { get; init; }
    /// <summary>summary | compact | detailed.</summary>
    public string View { get; init; } = "compact";
    public int Limit { get; init; }
    /// <summary>summary | gaps | all.</summary>
    public string ShowCoverage { get; init; } = "summary";
    /// <summary>0 = unlimited; otherwise ≥ 60.</summary>
    public int MaxWidth { get; init; } = 140;
    public string FailOn { get; init; } = "high";
}

/// <summary>Human-readable terminal report (group-by finding). All untrusted text passes through <see cref="TerminalText.Sanitize"/>.</summary>
public static class TableRenderer
{
    private const string Reset = "\u001b[0m";

    public static string Render(AssessmentReport r, TableOptions o)
    {
        var sb = new StringBuilder();
        var width = o.MaxWidth;
        void Line(string s = "") => sb.Append(width > 0 ? TerminalText.Truncate(s, width) : s).Append('\n');
        string Color(string text, string code) => o.UseColor ? $"\u001b[{code}m{text}{Reset}" : text;
        string Sev(string sev) => Color(sev.ToUpperInvariant(), sev switch
        {
            Severities.Critical => "1;35",
            Severities.High => "1;31",
            Severities.Medium => "33",
            Severities.Low => "36",
            _ => "2",
        });

        var m = r.Metadata;
        Line($"{ToolInfo.Name} {m.ToolVersion} - dependency vulnerability assessment");
        Line($"Target:   {TerminalText.Sanitize(m.TargetPath)}");
        Line($"Scanned:  {m.ScanTimestamp}");
        Line($"Sources:  {TerminalText.Sanitize(m.AdvisorySource)}");
        var statusColor = r.AssessmentStatus == AssessmentStatuses.Complete ? "32" : "1;31";
        var policyColor = r.PolicyStatus == PolicyStatuses.Pass ? "32" : r.PolicyStatus == PolicyStatuses.Fail ? "1;31" : "2";
        Line($"Status:   assessment={Color(r.AssessmentStatus, statusColor)}  policy={Color(r.PolicyStatus, policyColor)}  (fail-on: {o.FailOn})");
        Line();

        RenderCoverage(r, o, Line);

        var met = r.Metrics;
        var s = met.BySeverity;
        var enriched = m.EnrichmentSources is { Count: > 0 };
        if (enriched)
        {
            Line($"Intel:    {TerminalText.Sanitize(string.Join(" + ", m.EnrichmentSources!))}");
        }

        Line($"Findings: {met.DisplayedFindings} shown of {met.TotalFindings} ({met.FilteredOutFindings} filtered) | {met.UniqueAdvisories} advisories, {met.AffectedPackageVersions} package versions, {met.AffectedOccurrences} occurrences");
        Line($"  {Sev(Severities.Critical)} {s.Critical}  {Sev(Severities.High)} {s.High}  {Sev(Severities.Medium)} {s.Medium}  {Sev(Severities.Low)} {s.Low}  {Sev(Severities.Unknown)} {s.Unknown}"
             + $"  | direct {met.DirectFindings}  transitive {met.TransitiveFindings}  fixable {met.FixableFindings}  quick-wins {met.QuickWinFindings}  dev-only {met.DevOnlyFindings}  test-only {met.TestOnlyFindings}"
             + (enriched || met.KnownExploitedFindings > 0 ? $"  CISA KEV {met.KnownExploitedFindings}" : ""));
        Line();

        var findings = r.Findings;
        var limit = o.View == "summary" ? (o.Limit > 0 ? Math.Min(o.Limit, 10) : 10) : o.Limit;
        var shown = limit > 0 ? findings.Take(limit).ToList() : findings;

        if (findings.Count == 0)
        {
            var srcs = TerminalText.Sanitize(m.AdvisorySource);
            Line(r.AssessmentStatus == AssessmentStatuses.Failed
                ? "No findings: assessment failed; see operational errors."
                : $"No known vulnerabilities found in {r.Coverage.Assessed} assessed inventor{(r.Coverage.Assessed == 1 ? "y" : "ies")} against {srcs} at {m.ScanTimestamp}.");
        }
        else
        {
            var rows = shown.Select(f => new[]
            {
                f.Severity.Normalized,
                f.Severity.RawScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "-",
                TerminalText.Sanitize($"{f.Package.Ecosystem}:{f.Package.Name}"),
                TerminalText.Sanitize(f.Package.ResolvedVersion),
                f.RecommendedFix is null ? "-" : TerminalText.Sanitize(f.RecommendedFix) + (f.UpgradeType is null ? "" : $" ({f.UpgradeType})"),
                TerminalText.Sanitize(f.Advisory.Id),
                f.DependencyContext.Relationship + (f.DependencyContext.IsDev == true ? ",dev" : "") + (f.TestOnly ? ",test" : ""),
                f.Locations.Count.ToString(CultureInfo.InvariantCulture),
                Intel(f.ThreatIntel),
            }).Select(row => enriched ? row : row[..^1]).ToList();
            string[] header = enriched
                ? ["SEVERITY", "SCORE", "PACKAGE", "VERSION", "FIX", "ADVISORY", "RELATION", "LOCS", "INTEL"]
                : ["SEVERITY", "SCORE", "PACKAGE", "VERSION", "FIX", "ADVISORY", "RELATION", "LOCS"];
            var widths = header.Select((h, i) => Math.Max(h.Length, rows.Count == 0 ? 0 : rows.Max(row => row[i].Length))).ToArray();
            widths[2] = Math.Min(widths[2], 48);
            widths[5] = Math.Min(widths[5], 32);
            string Row(string[] cols) =>
                string.Join("  ", cols.Select((c, i) => TerminalText.Truncate(c, widths[i]).PadRight(widths[i]))).TrimEnd();

            Line(Row(header));
            for (var i = 0; i < shown.Count; i++)
            {
                var row = rows[i];
                var sevCell = row[0].ToUpperInvariant();
                row[0] = sevCell;
                var text = Row(row);
                text = width > 0 ? TerminalText.Truncate(text, width) : text;
                // Colour is applied after truncation so escape codes never count toward the width budget.
                sb.Append(o.UseColor && text.StartsWith(sevCell, StringComparison.Ordinal) ? Sev(shown[i].Severity.Normalized) + text[sevCell.Length..] : text);
                sb.Append('\n');
                var f = shown[i];
                if (o.View == "detailed")
                {
                    if (f.Advisory.Aliases.Count > 0) Line($"    aliases: {TerminalText.Sanitize(string.Join(", ", f.Advisory.Aliases))}");
                    if (f.Advisory.Summary.Length > 0) Line($"    {TerminalText.Sanitize(f.Advisory.Summary)}");
                    foreach (var loc in f.Locations)
                    {
                        Line($"    at {TerminalText.Sanitize(loc.ProjectPath)} [{TerminalText.Sanitize(loc.Context)}] {loc.DependencyContext}{(loc.LocalAlias is null ? "" : $" as {TerminalText.Sanitize(loc.LocalAlias)}")}{(loc.IsDev == true ? " (dev)" : "")}{(loc.IsTestProject ? " (test)" : "")}");
                    }

                    if (f.Severity.Vector is not null) Line($"    vector: {TerminalText.Sanitize(f.Severity.Vector)}");
                    if (f.ThreatIntel is { KnownExploited: true } kev)
                    {
                        Line($"    CISA KEV: added {TerminalText.Sanitize(kev.KevDateAdded ?? "?")}, due {TerminalText.Sanitize(kev.KevDueDate ?? "?")}, ransomware use {TerminalText.Sanitize(kev.KevRansomware ?? "?")}");
                    }

                    if (f.ThreatIntel?.EpssScore is { } es)
                    {
                        Line($"    EPSS: {es.ToString("0.#####", CultureInfo.InvariantCulture)} (percentile {(f.ThreatIntel.EpssPercentile ?? 0).ToString("0.#####", CultureInfo.InvariantCulture)}){(f.ThreatIntel.EpssDate is null ? "" : $" as of {TerminalText.Sanitize(f.ThreatIntel.EpssDate)}")}");
                    }
                }

                if (f.DependencyContext.Relationship == DependencyRelationships.Transitive && f.DependencyPath is { Count: > 0 })
                {
                    Line($"    introduced by: {TerminalText.Sanitize(string.Join(" -> ", f.DependencyPath))}");
                }
            }

            if (shown.Count < findings.Count)
            {
                Line($"... {findings.Count - shown.Count} more finding(s) not shown (use --limit 0).");
            }
        }

        if (r.OperationalErrors.Count > 0)
        {
            Line();
            Line(Color($"Operational errors ({r.OperationalErrors.Count}):", "1;31"));
            foreach (var e in r.OperationalErrors)
            {
                Line($"  [{e.Code}] {TerminalText.Sanitize(e.Scope)}: {TerminalText.Sanitize(e.Message)}");
            }
        }

        Line();
        Line($"Scope: {m.ScopeDisclaimer}");
        Line($"Boundary: {m.AssessmentBoundary}");
        return sb.ToString();
    }

    private static void RenderCoverage(AssessmentReport r, TableOptions o, Action<string> line)
    {
        var c = r.Coverage;
        line($"Coverage: {c.CoveragePercent.ToString("0.0", CultureInfo.InvariantCulture)}% | discovered {c.Discovered}, assessed {c.Assessed}, unassessed {c.Unassessed}, excluded {c.Excluded}, unsupported {c.Unsupported}, failed {c.Failed}; unresolved {c.UnresolvedItems.Count}, excluded packages {c.ExcludedPackages.Count}, excluded advisories {c.ExcludedAdvisories.Count}");
        var gaps = c.Items.Where(i => i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported or CoverageStatuses.Failed).ToList();
        var items = o.ShowCoverage switch
        {
            "all" => c.Items,
            "gaps" => gaps,
            _ => [],
        };

        if (o.ShowCoverage == "summary" && gaps.Count > 0)
        {
            line($"  WARNING: {gaps.Count} coverage gap(s) - results do not cover these inputs (use --show-coverage gaps).");
        }

        foreach (var i in items)
        {
            line($"  {i.Status,-11} {i.Ecosystem,-5} {TerminalText.Sanitize(i.ProjectPath)}{(string.IsNullOrEmpty(i.Reason) ? "" : " - " + TerminalText.Sanitize(i.Reason))}");
            if (!string.IsNullOrEmpty(i.Instructions))
            {
                line($"              fix: {TerminalText.Sanitize(i.Instructions)}");
            }
        }

        if (o.ShowCoverage != "summary")
        {
            foreach (var u in c.UnresolvedItems)
            {
                line($"  unresolved  {u.Ecosystem,-5} {TerminalText.Sanitize(u.ProjectPath)}: {TerminalText.Sanitize(u.Name)} {TerminalText.Sanitize(u.RawSpec)} - {TerminalText.Sanitize(u.Reason)}");
            }
        }

        line("");
    }

    /// <summary>"KEV", "E:43%", "KEV E:97%" or "-".</summary>
    internal static string Intel(ThreatIntel? ti)
    {
        if (ti is null)
        {
            return "-";
        }

        var parts = new List<string>();
        if (ti.KnownExploited) parts.Add("KEV");
        if (ti.EpssScore is { } e) parts.Add("E:" + Math.Round(e * 100, MidpointRounding.AwayFromZero).ToString("0", CultureInfo.InvariantCulture) + "%");
        return parts.Count == 0 ? "-" : string.Join(' ', parts);
    }
}
