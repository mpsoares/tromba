using Tromba.Engine;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private sealed record Panel(string Heading, List<string> Lines);
    private sealed record MenuEntry(string Label, Action Run);

    private List<Panel> _diagnostics = [];
    private readonly List<MenuEntry> _menu = [];
    private int _menuIndex;
    private object? _menuItem;
    private TuiScreen _menuReturn;
    public bool BlockingOnly { get; private set; }

    private List<ResultsTab> AvailableTabs()
    {
        var tabs = new List<ResultsTab> { ResultsTab.Findings, ResultsTab.Coverage };
        if (HasLicensesTab) tabs.Add(ResultsTab.Licenses);
        if (Outcome?.Report.Health is not null) tabs.Add(ResultsTab.Health);
        tabs.Add(ResultsTab.Diagnostics);
        if (HasManagedTab) tabs.Add(ResultsTab.Managed);
        return tabs;
    }

    private bool Blocks(Finding f) => Outcome?.Report.Metadata.PolicyDecision?.Blocks(f) == true;

    private bool BlocksManaged(ManagedFinding f) => Outcome?.Report.Metadata.PolicyDecision?.BlocksManaged(f) == true;

    private void ToggleBlockers()
    {
        var enable = !BlockingOnly;
        ResetTriage();
        BlockingOnly = enable;
        SwitchTab(ResultsTab.Findings);
        if (enable) GroupBy = "finding";
        Recompute();
        if (enable && Filtered.Count == 0 && FilteredManaged.Count > 0)
        {
            SwitchTab(ResultsTab.Managed);
        }

        if (enable)
        {
            var totalBlock = Filtered.Count + FilteredManaged.Count;
            SetToast(totalBlock == 0 ? "No blocking findings. Check policy, coverage and diagnostics."
                : $"Showing all {totalBlock} blocking findings. Display filters cleared.", error: false);
        }
    }

    private static List<Panel> Diagnostics(ScanOutcome outcome)
    {
        var report = outcome.Report;
        var rows = new List<Panel>();
        if (report.Feeds is { } feeds)
        {
            rows.Add(new Panel("Private feeds", [feeds.Summary()]));
            foreach (var i in feeds.Issues) rows.Add(new Panel("Incomplete", [i.Project, i.Reason]));
            foreach (var p in feeds.Packages)
                rows.Add(new Panel(p.Status, [$"{p.Ecosystem} {p.Name}@{p.Version}", p.Reason,
                    .. p.Locations.Select(l => $"{l.Project}  {l.Context}  {l.Relationship}  {string.Join(" > ", l.Path ?? [])}")]));
            foreach (var f in feeds.Fixes)
                rows.Add(new Panel("Feed fix", [f.Name, f.Reason + (f.Detail is null ? "" : $" ({f.Detail})"), $"Published {f.Published}  Feed {f.Target}"]));
        }
        foreach (var e in report.OperationalErrors)
            rows.Add(new Panel(e.Code, [e.Scope ?? "", e.Message]));
        foreach (var warning in outcome.Warnings)
            rows.Add(new Panel("Warning", [warning]));
        foreach (var gap in report.Coverage.Items.Where(i => i.Status is not (CoverageStatuses.Assessed or CoverageStatuses.Excluded)))
            rows.Add(new Panel(gap.Status, [gap.ProjectPath, gap.Reason ?? "", gap.Instructions ?? ""]));
        foreach (var s in report.SuppressedFindings ?? [])
            rows.Add(new Panel("Suppressed", [$"{s.RuleId} · {s.Package ?? "all packages"}", s.Reason, $"Owner {s.Author ?? "unspecified"} · expires {s.Expires}"]));
        if (report.Managed is { } managed)
        {
            foreach (var run in managed.Runs)
            {
                var detail = run.Status == ManagedRunStatuses.Failed
                    ? $"{run.ProblemCode}: {run.ProblemMessage}"
                    : run.CoverageNote ?? $"{run.FindingCount} finding(s)";
                rows.Add(new Panel($"Managed {run.Category}", [$"{run.Engine} {run.EngineVersion ?? ""} · {run.Status}", detail]));
            }

            foreach (var ms in managed.SuppressedFindings ?? [])
            {
                rows.Add(new Panel("Managed suppressed", [$"trivy/{ms.Category} · {ms.RuleId} · {ms.Target}", ms.Reason, $"Owner {ms.Author ?? "unspecified"} · expires {ms.Expires}"]));
            }
        }

        rows.Add(new Panel("Policy and provider evidence", [.. ReportText.AssessmentLines(report.Metadata)]));
        return rows;
    }

    private void Inspect(object item)
    {
        DetailItem = item;
        DetailScroll = 0;
        Screen = TuiScreen.Detail;
    }

    private void OpenActions(object? item)
    {
        if (Screen != TuiScreen.Advisories) _menuReturn = Screen;
        _menuItem = item;
        _menu.Clear();
        _menuIndex = 0;
        if (item is not null) _menu.Add(new("Explain selected item", () => Inspect(item)));
        if (WhyTargetOf(item) is not null)
            _menu.Add(new("Dependency paths", () => OpenWhy(item, _menuReturn)));
        if (item is Finding or PackageGroup)
            _menu.Add(new("Preview fix · read only", () => PreviewFix(item)));
        if (item is PackageGroup or ProjectGroup)
            _menu.Add(new("Choose an advisory", () => ChooseAdvisory(item)));
        if (item is Finding || item is PackageGroup { Findings.Count: 1 })
            _menu.Add(new("Suppress advisory…", () => { Inspect(item); OpenSuppress(); }));
        _menu.Add(new(BlockingOnly ? "Show all findings" : "Find all blocking findings", () =>
        {
            Screen = TuiScreen.Results;
            ToggleBlockers();
        }));
        _menu.Add(new("Policy and sources", () => Inspect(ViewReport().Metadata)));
        _menu.Add(new("Diagnostics", () => { Screen = TuiScreen.Results; SwitchTab(ResultsTab.Diagnostics); }));
        _menu.Add(new("Export report…", () => OpenExport(_menuReturn)));
        Screen = TuiScreen.Actions;
    }

    private void ChooseAdvisory(object group)
    {
        var findings = group is PackageGroup package ? package.Findings : ((ProjectGroup)group).Findings;
        _menuItem = group;
        _menu.Clear();
        _menuIndex = 0;
        foreach (var finding in findings)
        {
            var label = $"{(Blocks(finding) ? "BLOCK" : "     ")} {finding.Severity.Normalized}  {finding.Advisory.Id}  {finding.Package.Name}@{finding.Package.ResolvedVersion}";
            _menu.Add(new(label, () => OpenActions(finding)));
        }
        Screen = TuiScreen.Advisories;
    }

    private void MenuKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Escape or ConsoleKey.LeftArrow: Screen = _menuReturn; break;
            case ConsoleKey.Tab or ConsoleKey.DownArrow: _menuIndex = (_menuIndex + 1) % _menu.Count; break;
            case ConsoleKey.UpArrow: _menuIndex = (_menuIndex + _menu.Count - 1) % _menu.Count; break;
            case ConsoleKey.Home: _menuIndex = 0; break;
            case ConsoleKey.End: _menuIndex = _menu.Count - 1; break;
            case ConsoleKey.Enter: _menu[_menuIndex].Run(); break;
        }
    }

    private void RenderMenu(List<string> body, int width, int height)
    {
        var title = _menuItem switch
        {
            Finding f => $"{f.Package.Name}@{f.Package.ResolvedVersion} · {f.Advisory.Id}",
            ManagedFinding mf => $"trivy/{mf.Category} · {mf.RuleId} · {mf.Target}",
            PackageGroup g => $"{g.Name}@{g.ResolvedVersion} · {g.AdvisoryCount} advisories",
            ProjectGroup g => g.ProjectPath,
            _ => Tab.ToString(),
        };
        body.Add(_theme.Bold(" " + S(title)));
        body.Add("");
        var available = Math.Max(1, height - body.Count);
        var start = Math.Clamp(_menuIndex - available / 2, 0, Math.Max(0, _menu.Count - available));
        for (var i = start; i < Math.Min(start + available, _menu.Count); i++)
        {
            var text = S(_menu[i].Label);
            body.Add(i == _menuIndex ? Selection(text, width) : "  " + text);
        }
    }

    private void PreviewFix(object item)
    {
        var key = WhyTargetOf(item)!.Value;
        // A shared declaration must account for hidden advisories and locations of this version too.
        var findings = _active.Where(f => WhyTargetOf(f) == key).ToList();
        var report = ReportViews.Project(Outcome!.Report, findings, _active.Count, ["selected package version"]);
        var lines = new List<string>
        {
            $"{key.Name}@{key.Version} · {findings.Count} active advisories across all projects",
            "Read only · maximum upgrade minor · no commands run",
        };
        if (report.AssessmentStatus != AssessmentStatuses.Complete)
            lines.Add("Incomplete assessment · additional advisories may affect the proposed version.");
        try
        {
            var plan = FixPlanner.Build(report, Outcome.Occurrences, new FixOptions(), _active);
            foreach (var change in plan.Changes)
                lines.Add($"{change.File} · {change.From} -> {change.To} ({change.How})");
            foreach (var skip in plan.Skipped) lines.Add($"Skipped · {skip.Target ?? "no target"} · {skip.Reason}");
            foreach (var manual in plan.Manual)
            {
                lines.Add($"Manual · {manual.Reason}");
                lines.AddRange(manual.Commands);
            }
            lines.AddRange(plan.Notes);
            foreach (var file in plan.Files.Where(f => f.Changed))
            {
                lines.Add("");
                lines.AddRange(UnifiedDiff.Create(file.RelativePath, file.OriginalText, file.Text).Split('\n'));
            }
            if (plan.Steps.Count > 0) lines.Add("Verification steps (not run)");
            foreach (var step in plan.Steps) lines.Add($"  {step.WorkingDirectory} · {step.Display}");
            if (plan.Changes.Count == 0) lines.Add("No automatic edit planned.");
        }
        catch (Exception ex) when (ex is FixFileException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            lines.Add("Preview unavailable · " + ex.Message);
        }
        Inspect(new Panel("Fix preview", lines));
    }
}
