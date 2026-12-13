using System.Globalization;
using System.Text;
using Tromba.Model;
using Tromba.Render;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private static readonly string[] Spinner = ["|", "/", "-", "\\"];

    private static string S(string? s) => TerminalText.Sanitize(s);

    private static string F1(double? v) => v is { } d ? d.ToString("0.0", CultureInfo.InvariantCulture) : "";

    private static string Num(double v) => v.ToString("0.#####", CultureInfo.InvariantCulture);

    private static string Pct(double v) => v.ToString("0.0", CultureInfo.InvariantCulture) + "%";

    private static string Pad(string s, int w) => Ansi.Fit(s, w);

    /// <summary>One frame: exactly <paramref name="height"/> lines, each fitted to <paramref name="width"/> columns.</summary>
    public List<string> Render(int width, int height)
    {
        width = Math.Max(20, width);
        height = Math.Max(8, height);
        var body = new List<string>();
        var screenName = Screen switch
        {
            TuiScreen.Config => "Configuration",
            TuiScreen.Scanning => "Scanning",
            TuiScreen.Results => "Results",
            TuiScreen.Detail => "Detail",
            TuiScreen.Why => "Why (dependency paths)",
            TuiScreen.Suppress => "Suppress finding",
            _ => "Export report",
        };
        var title = _theme.Title(Pad($" {ToolInfo.Name} {ToolInfo.Version}  ·  {screenName}", width));
        var bodyHeight = height - 3; // title, toast/status, key bar
        if (ShowHelp)
        {
            body.AddRange(HelpLines());
        }
        else
        {
            switch (Screen)
            {
                case TuiScreen.Config: RenderConfig(body, width, bodyHeight); break;
                case TuiScreen.Scanning: RenderScanning(body); break;
                case TuiScreen.Results: RenderResults(body, width, bodyHeight); break;
                case TuiScreen.Detail: RenderDetail(body, width, bodyHeight); break;
                case TuiScreen.Why: RenderWhy(body, width, bodyHeight); break;
                case TuiScreen.Suppress: RenderSuppress(body); break;
                case TuiScreen.Export: RenderExport(body); break;
            }
        }

        var lines = new List<string>(height) { title };
        lines.AddRange(body.Take(bodyHeight).Select(l => Pad(l, width)));
        while (lines.Count < height - 2)
        {
            lines.Add(new string(' ', width));
        }

        var status = Toast is null ? "" : ToastError ? _theme.Error(S(Toast)) : _theme.Ok(S(Toast));
        if (Screen == TuiScreen.Config && ConfirmSave)
        {
            status = _theme.Warn($"Save configuration to {S(Form.ResolveSavePath())}? Comments are preserved. Enter/y: save  Esc/n: cancel");
        }

        lines.Add(Pad(status, width));
        lines.Add(_theme.Dim(Pad(KeyHints(), width)));
        return lines;
    }

    private string KeyHints()
    {
        if (ShowHelp)
        {
            return " any key: close help   Ctrl+C: quit";
        }

        return Screen switch
        {
            TuiScreen.Config => " ↑↓/Tab: field  Space/←→: toggle/cycle  Enter/F5/Ctrl+R: run scan  Ctrl+S/F2: save config  F1: help" + (HasScanned ? "  Esc: results" : "") + "  Ctrl+C: quit",
            TuiScreen.Scanning => " Esc: cancel scan   Ctrl+C: quit",
            TuiScreen.Results when Searching => " type to search  Enter: keep  Esc: clear  ↑↓: move",
            TuiScreen.Results => " ↑↓ Enter: detail  y: why  Tab/1-3: tabs  v: severity  f/u/w/p/t/d/k/o: filters  g: group  s: sort  /: search  x: reset  e: export  r: rerun  c: config  ?: help  q: quit",
            TuiScreen.Detail => " ↑↓/PgUp/PgDn: scroll  y: why  s: suppress  e/Ctrl+S: export  Esc: back  ?: help",
            TuiScreen.Why => " ↑↓/PgUp/PgDn: scroll  m: tree/paths  a: all versions  e/Ctrl+S: export  Esc: back  ?: help",
            TuiScreen.Suppress => " ↑↓/Tab: field  Enter: next/save  Ctrl+S/F2: save  Esc: cancel",
            _ => " Tab: scope  ←→: format  type: path  Enter/Ctrl+S: export  Esc: cancel",
        };
    }

    private List<string> HelpLines() =>
    [
        _theme.Bold("Controls"),
        "",
        _theme.Accent("Configuration"),
        "  ↑/↓, Tab/Shift+Tab   move between fields          Space, ←/→   toggle a checkbox or cycle a choice",
        "  typing / Backspace   edit text (Ctrl+U clears)     Enter        run scan (toggles on checkbox/choice)",
        "  F5 or Ctrl+R         run scan from any field       Ctrl+S / F2  save to the repository config (asks first)",
        "  Esc                  back to the last results",
        "",
        _theme.Accent("Results"),
        "  ↑/↓ PgUp/PgDn Home/End  move                       Enter        inspect the selected row",
        "  Tab, 1/2/3           Findings / Coverage / Licenses tabs",
        "  v                    severity threshold: ALL, LOW+, MED+, HIGH+, CRITICAL",
        "  f u w                fixable only, unfixable only, quick wins only",
        "  p t d k o            prod only, exclude test projects, direct only, KEV only, exclude optional",
        "  n                    hide statically unreachable findings (after a scan with reachability)",
        "  g / s                group (package, finding, project) / sort (cvss, epss, count, package, severity, reachability)",
        "  /                    live search (package, version, advisory id/alias, summary, project); x resets all",
        "  a / l                coverage: gaps only   ·   licenses: cycle tier filter",
        "  e  r  c  q           export, re-run scan, re-configure, quit",
        "  i                    assessment details, policy rules and provider freshness",
        "  y                    why: show all dependency paths introducing the selected package",
        "",
        _theme.Accent("Detail & Why"),
        "  ↑/↓ PgUp/PgDn        scroll                        s            suppress (writes the repository config)",
        "  y                    inspect all dependency paths  m / a        why: toggle tree/paths · toggle all versions",
        "  e                    export current results        Esc          back",
        "",
        "  Ctrl+C quits from anywhere; the exit code is the last scan's (0 before any scan).",
    ];

    // ------------------------------------------------------------------ config

    private void RenderConfig(List<string> body, int width, int bodyHeight)
    {
        if (ConfigError is not null)
        {
            body.Add(_theme.Error("Error: " + S(ConfigError)));
        }

        if (ConfigNotice is not null)
        {
            body.Add(_theme.Ok(S(ConfigNotice)));
        }

        var source = Form.LoadedConfigPath is { } p ? $"Repository config: {S(p)}" : "Repository config: none found (saving creates .tromba.yaml in the target)";
        body.Add(_theme.Dim(source));

        var rows = new List<(string Text, int FieldIndex)>();
        var section = "";
        for (var i = 0; i < ConfigForm.Fields.Count; i++)
        {
            var f = ConfigForm.Fields[i];
            if (f.Section != section && f.Section.Length > 0)
            {
                section = f.Section;
                rows.Add((_theme.Bold("── " + section + " "), -1));
            }
            else if (f.Kind == FieldKind.Button)
            {
                rows.Add(("", -1));
            }

            rows.Add((FieldLine(f, i == Form.Cursor, width), i));
        }

        var available = Math.Max(3, bodyHeight - body.Count);
        var cursorRow = rows.FindIndex(r => r.FieldIndex == Form.Cursor);
        var start = Math.Clamp(cursorRow - (available / 2), 0, Math.Max(0, rows.Count - available));
        body.AddRange(rows.Skip(start).Take(available).Select(r => r.Text));
    }

    private string FieldLine(ConfigField f, bool focused, int width)
    {
        if (f.Kind == FieldKind.Button)
        {
            return focused ? "  " + _theme.Reverse(f.Label) : "  " + _theme.Bold(f.Label);
        }

        var v = Form[f.Id];
        var value = f.Kind switch
        {
            FieldKind.Bool => Form.Bool(f.Id) ? "[x]" : "[ ]",
            FieldKind.Choice => $"‹ {(v.Length == 0 ? "all" : v)} ›",
            _ => S(v) + (focused ? "█" : ""),
        };
        var label = (f.Label + " ").PadRight(24, '.');
        var mod = Form.Modified.Contains(f.Id) ? "*" : " ";
        var line = $" {mod}{label} {value}";
        if (focused)
        {
            line = _theme.Reverse(Ansi.Fit(line, Math.Min(width - 2, Math.Max(40, Ansi.VisibleLength(line) + 1))));
            if (f.Hint.Length > 0)
            {
                line += "  " + _theme.Dim(f.Hint);
            }
        }

        return line;
    }

    // ------------------------------------------------------------------ scanning

    private void RenderScanning(List<string> body)
    {
        body.Add("");
        var target = S(LastOptions?.Target);
        body.Add($"  {_theme.Accent(Spinner[SpinnerFrame % Spinner.Length])} Scanning {target}");
        body.Add("");
        body.Add($"  Elapsed: {(int)ScanElapsed.TotalSeconds}s");
        var sources = LastOptions is null ? "" : string.Join(", ", LastOptions.Sources.Select(S));
        body.Add($"  Sources: {sources}" + (LastOptions is { Enrichments.Count: > 0 } o ? $"   Enrichment: {string.Join(", ", o.Enrichments)}" : ""));
        if (LastOptions?.AllowRestore == true)
        {
            body.Add(_theme.Warn("  --allow-restore is on: dotnet restore runs for projects without project.assets.json"));
        }

        body.Add("");
        body.Add(CancelRequested ? _theme.Warn("  Cancelling…") : _theme.Dim("  Press Esc to cancel and return to the configuration screen."));
    }

    // ------------------------------------------------------------------ results

    private void RenderResults(List<string> body, int width, int bodyHeight)
    {
        var r = Outcome!.Report;
        var m = FilteredMetrics;
        var c = r.Coverage;
        var policy = r.PolicyStatus switch
        {
            PolicyStatuses.Pass => _theme.Ok("PASS"),
            PolicyStatuses.Fail => _theme.Error("FAIL"),
            _ => _theme.Dim(r.PolicyStatus),
        };
        body.Add($" Findings {m.DisplayedFindings}/{_active.Count}   "
                 + $"{_theme.Severity(Severities.Critical, $" C {m.BySeverity.Critical} ")} {_theme.Severity(Severities.High, $"H {m.BySeverity.High}")} "
                 + $"{_theme.Severity(Severities.Medium, $"M {m.BySeverity.Medium}")} {_theme.Severity(Severities.Low, $"L {m.BySeverity.Low}")} {_theme.Dim($"U {m.BySeverity.Unknown}")}   "
                 + $"KEV {m.KnownExploitedFindings}   Fixable {m.FixableFindings}");
        body.Add($" Assessment {S(r.AssessmentStatus)}   Policy {policy}   [i] Policy and sources");
        if (r.Metadata.PolicyDecision is { } gate)
        {
            var scope = gate.Scope == "all-active" ? "all active findings" : "scan filters";
            body.Add($" {gate.BlockingFindings} blocking out of {gate.InputFindings} findings evaluated · {scope}");
        }

        var second = new StringBuilder();
        second.Append(CultureInfo.InvariantCulture, $" Coverage {c.Assessed}/{ReportText.Eligible(c)} ({Pct(c.CoveragePercent)})");
        if (r.BaselineSummary is { } b)
        {
            second.Append(CultureInfo.InvariantCulture, $"   Baseline: {b.NewCount} new, {b.ExistingCount} existing, {b.ResolvedCount} resolved");
            if (b.SuppressedCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.SuppressedCount} suppressed");
            }

            if (b.UnconfirmedCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.UnconfirmedCount} unconfirmed");
            }

            if (b.NewlyKevCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.NewlyKevCount} newly KEV");
            }
        }

        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            second.Append(CultureInfo.InvariantCulture, $"   Suppressed {sup.Count}");
        }

        body.Add(second.ToString());
        if (c.CoveragePercent < 100 && ReportText.Eligible(c) > 0)
        {
            body.Add(_theme.Warn($" ! Partial coverage: {ReportText.CoverageGaps(c)}. See the Coverage tab (2)."));
        }

        string Tab_(ResultsTab t, string label) => Tab == t ? _theme.Reverse($" {label} ") : $" {label} ";
        var tabs = Tab_(ResultsTab.Findings, "1 Findings") + Tab_(ResultsTab.Coverage, "2 Coverage") + (HasLicensesTab ? Tab_(ResultsTab.Licenses, "3 Licenses") : "");
        body.Add(tabs);
        body.Add(FilterChips());

        var header = Tab switch
        {
            ResultsTab.Coverage => $"   {"STATUS",-11} {"ECO",-5} {"PROJECT",-48} REASON",
            ResultsTab.Licenses => $"   {"TIER",-16} {"LICENSE",-22} {"PACKAGE",-44} PROJECTS",
            _ => GroupBy switch
            {
                "finding" => $"   {"SEVERITY",-15} {"KEV",-3} {"ADVISORY",-22} {"PACKAGE",-40} {"FIX",-12} SUMMARY",
                "project" => $"   {"SEVERITY",-15} {"PROJECT",-56} {"FINDINGS",-9} {"PKGS",-5} SEVERITIES",
                _ => $"   {"SEVERITY",-15} {"KEV",-3} {"PACKAGE",-44} {"FIX",-14} {"ADV",-4} SEVERITIES  CONTEXT",
            },
        };
        body.Add(_theme.Bold(header));

        _viewportRows = Math.Max(1, bodyHeight - body.Count);
        ClampCursor();
        var rows = RowTexts();
        if (rows.Count == 0)
        {
            body.Add(_theme.Dim(Tab == ResultsTab.Findings
                ? (_active.Count == 0 ? "   No active findings for the assessed inventories." : "   No findings match the current filters (x resets).")
                : "   Nothing to show."));
            return;
        }

        for (var i = Scroll; i < Math.Min(rows.Count, Scroll + _viewportRows); i++)
        {
            body.Add(i == Cursor ? _theme.Reverse(Ansi.Fit(Ansi.Strip(rows[i]), width - 2)) : rows[i]);
        }
    }

    private string FilterChips()
    {
        var chips = new List<string>();
        if (SeveritiesFilter.Count > 0)
        {
            chips.Add($"severity {string.Join(",", SeveritiesFilter.Select(s => s.ToUpperInvariant()))}");
        }
        else
        {
            chips.Add($"severity {SeverityThresholdLabels[SeverityIndex]}");
        }

        if (MinEpss > 0) chips.Add($"epss>={Num(MinEpss)}");
        if (FixableOnly) chips.Add("fixable");
        if (UnfixableOnly) chips.Add("unfixable");
        if (QuickWinsOnly) chips.Add("quick-wins");
        if (ProdOnly) chips.Add("prod-only");
        if (ExcludeTestProjects) chips.Add("no-tests");
        if (DirectOnly) chips.Add("direct-only");
        if (KevOnly) chips.Add("KEV-only");
        if (ExcludeOptional) chips.Add("no-optional");
        if (HideUnreachable) chips.Add("hide-unreachable");
        chips.Add($"group {GroupBy}");
        chips.Add($"sort {Sort}");
        if (Tab == ResultsTab.Coverage) chips.Add(CoverageGapsOnly ? "gaps only" : "all items");
        if (Tab == ResultsTab.Licenses) chips.Add($"tier {LicenseTierFilters[LicenseTierIndex]}");
        var search = Searching ? _theme.Accent($"/{S(Search)}█") : Search.Length > 0 ? _theme.Accent($"search \"{S(Search)}\"") : "";
        return " " + _theme.Dim(string.Join(" · ", chips)) + (search.Length > 0 ? "  " + search : "");
    }

    private string Sev(string severity, double? score)
    {
        var label = severity.ToUpperInvariant() + (score is { } s ? " " + F1(s) : "");
        return _theme.Severity(severity, label.PadRight(15));
    }

    private string KevMark(bool kev) => kev ? _theme.Kev("KEV") : "   ";

    private List<string> RowTexts()
    {
        switch (Tab)
        {
            case ResultsTab.Coverage:
                return VisibleCoverage().Select(i =>
                {
                    var status = i.Status == CoverageStatuses.Assessed ? _theme.Ok(i.Status.PadRight(11)) : i.Status == CoverageStatuses.Excluded ? _theme.Dim(i.Status.PadRight(11)) : _theme.Warn(i.Status.PadRight(11));
                    return $"   {status} {S(i.Ecosystem),-5} {Ansi.Fit(S(i.ProjectPath), 48)} {S(i.Reason)}";
                }).ToList();
            case ResultsTab.Licenses:
                return VisibleLicenses().Select(l =>
                {
                    var tier = l.Tier switch
                    {
                        Engine.LicenseTiers.StrongCopyleft => _theme.Error(l.Tier.PadRight(16)),
                        Engine.LicenseTiers.WeakCopyleft => _theme.Warn(l.Tier.PadRight(16)),
                        Engine.LicenseTiers.Unknown => _theme.Dim(l.Tier.PadRight(16)),
                        _ => _theme.Ok(l.Tier.PadRight(16)),
                    };
                    return $"   {tier} {Ansi.Fit(S(l.License), 22)} {Ansi.Fit(S($"{l.Name}@{l.ResolvedVersion}"), 44)} {(l.Projects?.Count ?? 0)}{(l.Allowed ? "  (allowed)" : "")}";
                }).ToList();
        }

        return GroupBy switch
        {
            "finding" => Filtered.Select(f =>
                $"   {Sev(f.Severity.Normalized, f.Severity.RawScore)} {KevMark(f.ThreatIntel?.KnownExploited == true)} {Ansi.Fit(S(f.Advisory.Id), 22)} {Ansi.Fit(S($"{f.Package.Name}@{f.Package.ResolvedVersion}"), 40)} {Ansi.Fit(S(f.RecommendedFix ?? "-"), 12)} {S(f.Advisory.Summary)}").ToList(),
            "project" => ProjectGroups.Select(g =>
                $"   {Sev(g.MaxSeverity, g.MaxRawScore)} {Ansi.Fit(S(g.ProjectPath), 56)} {g.FindingCount,-9} {g.PackageCount,-5} {Grouping.Chips(g.Counts)}").ToList(),
            _ => PackageGroups.Select(g =>
                $"   {Sev(g.MaxSeverity, g.MaxRawScore)} {KevMark(g.HasKev)} {Ansi.Fit(S($"{g.Name}@{g.ResolvedVersion}"), 44)} {Ansi.Fit(g.TargetFix is null ? "-" : ">= " + S(g.TargetFix), 14)} {g.AdvisoryCount,-4} {Grouping.Chips(g.Counts),-11} {ReportText.ContextBadge(g.Relationship, g.IsDev, g.IsOptional)}").ToList(),
        };
    }

    // ------------------------------------------------------------------ detail

    private void RenderDetail(List<string> body, int width, int bodyHeight)
    {
        var lines = DetailLines(DetailItem, width - 1);
        _viewportRows = Math.Max(1, bodyHeight - 1);
        DetailScroll = Math.Clamp(DetailScroll, 0, Math.Max(0, lines.Count - _viewportRows));
        body.AddRange(lines.Skip(DetailScroll).Take(_viewportRows));
        if (lines.Count > _viewportRows)
        {
            body.Add(_theme.Dim($" lines {DetailScroll + 1}-{Math.Min(lines.Count, DetailScroll + _viewportRows)} of {lines.Count}"));
        }
    }

    private void RenderWhy(List<string> body, int width, int bodyHeight)
    {
        var lines = WhyLines(width - 1);
        _viewportRows = Math.Max(1, bodyHeight - 1);
        WhyScroll = Math.Clamp(WhyScroll, 0, Math.Max(0, lines.Count - _viewportRows));
        body.AddRange(lines.Skip(WhyScroll).Take(_viewportRows));
        if (lines.Count > _viewportRows)
        {
            body.Add(_theme.Dim($" lines {WhyScroll + 1}-{Math.Min(lines.Count, WhyScroll + _viewportRows)} of {lines.Count}"));
        }
    }

    /// <summary>Rendered lines for the interactive Why screen (public for tests).</summary>
    public List<string> WhyLines(int width)
    {
        var raw = new List<string>();
        var report = WhyReport;
        if (report is null || !report.Found)
        {
            raw.Add($"No dependency paths found for {S(report?.Query.Raw ?? "")}.");
            if (ProdOnly || ExcludeTestProjects)
            {
                raw.Add(_theme.Dim("Active triage filters (prod-only / no-tests) are applied; press x on Results to clear."));
            }

            return raw;
        }

        var modeTag = WhyTreeMode ? "tree" : "paths";
        var scopeTag = WhyAllVersions ? "all versions" : "this version";
        var filterTag = (ProdOnly ? " · prod-only" : "") + (ExcludeTestProjects ? " · no-tests" : "");
        raw.Add(_theme.Dim($" View: {modeTag} (m to toggle) · Scope: {scopeTag} (a to toggle){filterTag}"));
        raw.Add("");

        for (var pi = 0; pi < report.Packages.Count; pi++)
        {
            if (pi > 0)
            {
                raw.Add("");
                raw.Add(_theme.Accent(new string('─', Math.Min(60, width))));
                raw.Add("");
            }

            var pkg = report.Packages[pi];
            var pathWord = pkg.TotalPaths == 1 ? "path" : "paths";
            var projWord = pkg.ProjectCount == 1 ? "project" : "projects";
            var trunc = pkg.AnyTruncated ? "+" : "";
            raw.Add(_theme.Bold($"{S(pkg.Name)}@{S(pkg.ResolvedVersion)}") + $"  ({S(pkg.Ecosystem)})  ·  {pkg.ProjectCount} {projWord}, {pkg.TotalPaths}{trunc} {pathWord}");

            var pkgFindings = _active.Where(f =>
                f.Package.Ecosystem == pkg.Ecosystem
                && string.Equals(f.Package.Name, pkg.Name, Ecosystems.NameComparison(pkg.Ecosystem))
                && f.Package.ResolvedVersion == pkg.ResolvedVersion).ToList();
            if (pkgFindings.Count > 0)
            {
                var top = pkgFindings.OrderByDescending(f => Severities.Rank(f.Severity.Normalized)).ThenByDescending(f => f.Severity.RawScore ?? -1).First();
                var kev = pkgFindings.Any(f => f.ThreatIntel?.KnownExploited == true);
                var fix = pkgFindings.Select(f => f.RecommendedFix).Where(x => !string.IsNullOrEmpty(x)).OrderByDescending(x => x!, Comparer<string>.Create(Versioning.SemVer.Compare)).FirstOrDefault();
                raw.Add($"  Advisories: {pkgFindings.Count} · max {_theme.Severity(top.Severity.Normalized, top.Severity.Normalized.ToUpperInvariant())}"
                        + (kev ? " · " + _theme.Kev("CISA KEV") : "")
                        + (fix is not null ? $" · fix >= {S(fix)}" : ""));
            }

            if (pkg.DirectIntroducers.Count > 0)
            {
                raw.Add($"  Direct introducers: {string.Join(", ", pkg.DirectIntroducers.Select(S))}");
            }

            foreach (var ctx in pkg.Contexts)
            {
                raw.Add("");
                raw.AddRange(WhyRenderer.RenderContextLines(ctx, WhyTreeMode, _color, indent: "  "));
            }
        }

        var wrapped = new List<string>();
        foreach (var line in raw)
        {
            Wrap(line, Math.Max(20, width), wrapped);
        }

        return wrapped;
    }

    /// <summary>Plain-text detail content (wrapped). Public for tests.</summary>
    public List<string> DetailLines(object? item, int width)
    {
        var raw = new List<string>();
        switch (item)
        {
            case ReportMetadata metadata:
                raw.Add(_theme.Bold("Assessment details"));
                raw.AddRange(ReportText.AssessmentLines(metadata).Select(S));
                break;
            case Finding f:
                FindingDetail(raw, f);
                break;
            case PackageGroup g:
                raw.Add(_theme.Bold($"{S(g.Name)} {S(g.ResolvedVersion)}") + $"  ({S(g.Ecosystem)}, {ReportText.ContextBadge(g.Relationship, g.IsDev, g.IsOptional)})");
                raw.Add($"Advisories: {g.AdvisoryCount}   Severities: {Grouping.Chips(g.Counts)}   Fixable: {g.FixableCount}/{g.AdvisoryCount}" + (g.HasKev ? "   " + _theme.Kev("CISA KEV") : ""));
                raw.Add($"Upgrade target: {(g.TargetFix is null ? "no single fixed version covers every advisory" : ">= " + S(g.TargetFix))}");
                if (g.License is not null) raw.Add($"License: {S(g.License)} ({S(g.LicenseTier)})");
                raw.Add($"Projects: {string.Join(", ", g.Projects.Select(S))}");
                foreach (var f in g.Findings)
                {
                    raw.Add("");
                    raw.Add(_theme.Accent(new string('─', Math.Min(60, width))));
                    FindingDetail(raw, f);
                }

                break;
            case ProjectGroup p:
                raw.Add(_theme.Bold(S(p.ProjectPath)));
                raw.Add($"Findings: {p.FindingCount}   Packages: {p.PackageCount}   Severities: {Grouping.Chips(p.Counts)}");
                raw.Add("");
                foreach (var f in p.Findings)
                {
                    raw.Add($"{f.Severity.Normalized.ToUpperInvariant(),-9} {S(f.Advisory.Id),-22} {S(f.Package.Name)}@{S(f.Package.ResolvedVersion)} -> {S(f.RecommendedFix ?? "no fix listed")}  {S(f.Advisory.Summary)}");
                }

                break;
            case LicenseInventoryItem l:
                raw.Add(_theme.Bold($"{S(l.Name)} {S(l.ResolvedVersion)}") + $"  ({S(l.Ecosystem)}, {S(l.Relationship)}{(l.IsDev == true ? ", dev" : "")}{(l.IsOptional == true ? ", optional" : "")}{(l.IsTestOnly ? ", test" : "")})");
                raw.Add($"License: {S(l.License)}" + (l.LicenseSource is { Length: > 0 } ls ? $"  (from {S(ls)})" : ""));
                raw.Add($"Tier: {S(l.Tier)}" + (l.Allowed ? $"   allowed: {S(l.AllowReason)}" + (l.AllowExpires is not null ? $" (expires {S(l.AllowExpires)})" : "") : ""));
                if (l.Obligations is { Count: > 0 } obs) raw.Add($"Obligations: {string.Join(", ", obs.Select(S))}");
                if (!string.IsNullOrWhiteSpace(l.Authors)) raw.Add($"Authors: {S(l.Authors)}");
                if (!string.IsNullOrWhiteSpace(l.Copyright)) raw.Add($"Copyright: {S(l.Copyright)}");
                if (!string.IsNullOrWhiteSpace(l.ProjectUrl)) raw.Add($"Project URL: {S(l.ProjectUrl)}");
                if (!string.IsNullOrWhiteSpace(l.RepositoryUrl)) raw.Add($"Repository: {S(l.RepositoryUrl)}");
                if (!string.IsNullOrWhiteSpace(l.LicenseUrl)) raw.Add($"License URL: {S(l.LicenseUrl)}");
                raw.Add("Projects:");
                raw.AddRange((l.Projects ?? []).Select(p => "  " + S(p)));
                raw.Add(_theme.Dim("Press y to inspect all dependency paths introducing this package."));
                break;
            case CoverageItem ci:
                raw.Add(_theme.Bold(S(ci.ProjectPath)));
                raw.Add($"Ecosystem: {S(ci.Ecosystem)}   Status: {S(ci.Status)}");
                if (ci.InventoryPath is not null) raw.Add($"Inventory: {S(ci.InventoryPath)}");
                if (ci.Reason is not null) raw.Add($"Reason: {S(ci.Reason)}");
                if (ci.Instructions is not null) raw.Add($"How to fix: {S(ci.Instructions)}");
                break;
            default:
                raw.Add("Nothing selected.");
                break;
        }

        var wrapped = new List<string>();
        foreach (var line in raw)
        {
            Wrap(line, Math.Max(20, width), wrapped);
        }

        return wrapped;
    }

    private void FindingDetail(List<string> raw, Finding f)
    {
        var sev = f.Severity;
        raw.Add(_theme.Bold($"{S(f.Package.Name)} {S(f.Package.ResolvedVersion)}") + $"  ({S(f.Package.Ecosystem)}" + (f.Package.LocalAlias is { } alias ? $", installed as {S(alias)}" : "") + ")");
        raw.Add($"Advisory: {S(f.Advisory.Id)}" + (f.Advisory.Aliases.Count > 0 ? $"   Aliases: {string.Join(", ", f.Advisory.Aliases.Select(S))}" : ""));
        raw.Add($"Severity: {_theme.Severity(sev.Normalized, sev.Normalized.ToUpperInvariant())}" + (sev.RawScore is { } rs ? $" {F1(rs)}" : "") + (sev.Source is { } src ? $" (from {S(src)})" : ""));
        if (sev.Vector is { } vec) raw.Add($"Vector: {S(vec)}");
        if (f.Advisory.Summary.Length > 0) raw.Add($"Summary: {S(f.Advisory.Summary)}");
        if (f.ThreatIntel is { } ti)
        {
            if (ti.KnownExploited)
            {
                raw.Add(_theme.Kev("CISA KEV") + $" added {S(ti.KevDateAdded ?? "?")}, due {S(ti.KevDueDate ?? "?")}" + (ti.KevRansomware is { } rw ? $", ransomware use: {S(rw)}" : ""));
            }

            if (ti.EpssScore is { } es)
            {
                raw.Add($"EPSS: {Num(es)} (percentile {Num(ti.EpssPercentile ?? 0)})" + (ti.EpssDate is { } d ? $" as of {S(d)}" : ""));
            }
        }

        if (f.Reachability is { } ra)
        {
            raw.Add($"Reachability: {S(ra.Status)}" + (ra.Level is { } lvl ? $" ({S(lvl)} level)" : "") + (ra.Reason is { } why ? $": {S(why)}" : ""));
            foreach (var ev in ra.Evidence ?? [])
            {
                raw.Add($"  {S(ev)}");
            }
        }

        raw.Add($"Recommended fix: {(f.RecommendedFix is { } fix ? ">= " + S(fix) + (f.UpgradeType is { } ut ? $" ({S(ut)})" : "") : "none listed")}   Fixable: {(f.IsFixable ? "yes" : "no")}" + (f.BaselineStatus is { } bs ? $"   Baseline: {S(bs)}" + (f.NewlyKev ? " (newly KEV)" : "") : ""));
        raw.Add($"Context: {ReportText.ContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)}" + (f.TestOnly ? "   (test projects only)" : ""));
        if (f.DependencyPath is { Count: > 0 } chain) raw.Add($"Introduced by: {string.Join(" -> ", chain.Select(S))}");
        if (Outcome is not null && (Outcome.Graphs.Count > 0 || Outcome.Occurrences.Count > 0))
        {
            var why = Inventory.WhyAnalyzer.Analyze(EffectiveGraphs(),
                new Inventory.WhyQuery(f.Package.Name, f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion),
                new Inventory.WhyOptions { MaxPaths = Inventory.WhyOptions.DefaultMaxPaths, ProdOnly = ProdOnly, ExcludeTestProjects = ExcludeTestProjects });
            if (why.Packages.FirstOrDefault() is { } wp && wp.TotalPaths > 0)
            {
                var pWord = wp.TotalPaths == 1 ? "path" : "paths";
                var intro = wp.DirectIntroducers.Count > 0 ? $" via {string.Join(", ", wp.DirectIntroducers.Take(4).Select(S))}" + (wp.DirectIntroducers.Count > 4 ? ", ..." : "") : "";
                raw.Add($"Dependency paths: {wp.TotalPaths}{(wp.AnyTruncated ? "+" : "")} {pWord}{intro}  (press y for full tree)");
            }
        }
        raw.Add("Locations:");
        foreach (var l in f.Locations)
        {
            var kind = l.IsTestProject ? _theme.Dim("[test]") : _theme.Accent("[prod]");
            raw.Add($"  {kind} {S(l.ProjectPath)} ({S(l.Context)}) {S(l.DependencyContext)}{(l.IsDev == true ? ", dev" : "")}{(l.IsOptional == true ? ", optional" : "")} · {S(l.InventoryPath)}");
            if (l.DependencyPath is { Count: > 1 } lp) raw.Add($"      via {string.Join(" -> ", lp.Select(S))}");
        }

        if (f.Remediation.Count > 0)
        {
            raw.Add("Remediation candidates:");
            raw.AddRange(f.Remediation.Select(rc => $"  - {S(rc.Type)} {S(rc.Version)}" + (rc.RangeType is { } rt ? $" ({S(rt)})" : "") + (rc.AdvisoryId is { } aid ? $" from {S(aid)}" : "")));
        }

        if (f.Advisory.References.Count > 0)
        {
            raw.Add("References:");
            raw.AddRange(f.Advisory.References.Select(r => $"  - {(r.Type is { } t ? S(t) + ": " : "")}{S(r.Url)}"));
        }

        if (f.Limitations.Count > 0)
        {
            raw.Add("Limitations:");
            raw.AddRange(f.Limitations.Select(l => "  - " + S(l)));
        }

        raw.Add($"Sources: {string.Join(", ", f.Advisory.Sources.Select(S))}" + (f.Advisory.Published is { } pub ? $"   Published {S(pub)}" : "") + (f.Advisory.Modified is { } mod ? $"   Modified {S(mod)}" : ""));
    }

    private static void Wrap(string line, int width, List<string> output)
    {
        if (Ansi.VisibleLength(line) <= width || line.Contains('\u001b', StringComparison.Ordinal))
        {
            output.Add(line);
            return;
        }

        var indent = line.Length - line.TrimStart(' ').Length + 2;
        var rest = line;
        var first = true;
        while (rest.Length > 0)
        {
            var max = first ? width : width - indent;
            if (rest.Length <= max)
            {
                output.Add(first ? rest : new string(' ', indent) + rest);
                break;
            }

            var cut = rest.LastIndexOf(' ', max);
            if (cut <= max / 3)
            {
                cut = max;
            }

            output.Add(first ? rest[..cut] : new string(' ', indent) + rest[..cut]);
            rest = rest[cut..].TrimStart(' ');
            first = false;
        }
    }

    // ------------------------------------------------------------------ forms

    private void RenderSuppress(List<string> body)
    {
        body.Add("");
        body.Add(_theme.Bold("  Suppress a finding (time-bounded; written to the repository config)"));
        body.Add(_theme.Dim($"  Config: {S(Form.ResolveSavePath())}"));
        body.Add("");
        for (var i = 0; i < SuppressLabels.Length; i++)
        {
            var focused = i == SuppressFocus;
            var line = $"  {SuppressLabels[i].PadRight(22, '.')} {S(SuppressValues[i])}{(focused ? "█" : "")}";
            body.Add(focused ? _theme.Reverse(line) : line);
        }

        body.Add("");
        body.Add(SuppressFocus == 5 ? "  " + _theme.Reverse("[ Save suppression ]") : "  " + _theme.Bold("[ Save suppression ]"));
        if (SuppressError is not null)
        {
            body.Add("");
            body.Add(_theme.Error("  " + S(SuppressError)));
        }
    }

    private void RenderExport(List<string> body)
    {
        body.Add("");
        string Option(string text, bool selected) => selected ? _theme.Reverse($" {text} ") : $" {text} ";
        body.Add("  Scope   " + Option($"Current view ({Filtered.Count})", !ExportFull)
            + Option($"Full assessment ({_active.Count})", ExportFull) + "   Tab to switch");
        var filters = ViewPredicates();
        body.Add("  Filters " + (ExportFull || filters.Count == 0 ? "none" : S(string.Join(", ", filters))));
        if (Outcome!.Report.Metadata.PolicyDecision is { } gate)
            body.Add($"  Policy  {gate.Status} · {gate.Scope} · {gate.InputFindings} findings evaluated");
        body.Add("");
        var formats = string.Join(" ", ExportFormats.Select((f, i) => i == ExportFormatIndex ? _theme.Reverse($" {f} ") : $" {f} "));
        body.Add($"  Format: {formats}");
        body.Add($"  Path:   {S(ExportPath)}█");
        body.Add(_theme.Dim("          relative paths resolve against the current directory; the file is written atomically"));
        if (ExportError is not null)
        {
            body.Add("");
            body.Add(_theme.Error("  " + S(ExportError)));
        }
    }
}
