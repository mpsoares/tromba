using Tromba.Config;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private static readonly string[] CurateFields = ["License ID", "Reason", "Author", "Reference", "Review by YYYY-MM-DD", "Expires YYYY-MM-DD"];
    private readonly string[] _curateValues = new string[CurateFields.Length];
    private int _curateFocus;
    private LicenseInventoryItem? _curateItem;
    private string? _curateError;
    private int _curateScroll;
    private sealed record Preview(string Settings, string Text, string Mode, string Verdict, string Impact);
    private Preview? _preview;

    private void OpenCuration()
    {
        if (SelectedItem() is not LicenseInventoryItem item) return;
        if (!LicenseTiers.IsUnknownMarker(item.License))
        {
            Toast = "This package has a license declaration. Review it in the repository config.";
            return;
        }
        _curateItem = item;
        Array.Fill(_curateValues, "");
        _curateFocus = 0;
        _curateError = null;
        _preview = null;
        _editing = null;
        Screen = TuiScreen.Curate;
    }

    private void CurateKey(ConsoleKeyInfo k)
    {
        if (k.Key == ConsoleKey.Escape)
        {
            if (_preview is null) Screen = TuiScreen.Results;
            _preview = null;
            return;
        }
        if (k.Key == ConsoleKey.Enter || (IsSave(k) && _preview is null))
        {
            PreviewOrSave();
            return;
        }
        if (_preview is not null)
        {
            switch (k.Key)
            {
                case ConsoleKey.UpArrow: _curateScroll = Math.Max(0, _curateScroll - 1); break;
                case ConsoleKey.DownArrow: _curateScroll++; break;
                case ConsoleKey.PageUp: _curateScroll = Math.Max(0, _curateScroll - _viewportRows); break;
                case ConsoleKey.PageDown: _curateScroll += _viewportRows; break;
                case ConsoleKey.Home: _curateScroll = 0; break;
            }
            return;
        }
        _curateError = null;
        var count = CurateFields.Length;
        if (k.Key == ConsoleKey.UpArrow || (k.Key == ConsoleKey.Tab && k.Modifiers.HasFlag(ConsoleModifiers.Shift)))
            _curateFocus = (_curateFocus + count - 1) % count;
        else if (k.Key is ConsoleKey.Tab or ConsoleKey.DownArrow)
            _curateFocus = (_curateFocus + 1) % count;
        else
            _curateValues[_curateFocus] = Edit(CurateFields[_curateFocus], _curateValues[_curateFocus], k);
    }

    private void PreviewOrSave()
    {
        var item = _curateItem!;
        var path = CatalogPath();
        string? Value(int i) => _curateValues[i].Trim() is { Length: > 0 } v ? v : null;
        try
        {
            var rule = new LicenseOverride($"{item.Ecosystem}:{item.Name}", Value(0) ?? "", Value(1) ?? "", item.ResolvedVersion,
                item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) ? "unknown-only" : "always",
                Value(2), Value(3), Value(4), Value(5));
            if (item.Name.IndexOfAny(['*', '?']) >= 0 || item.ResolvedVersion.Contains('*', StringComparison.Ordinal))
                throw new ConfigException("Select an exact package and version.");
            var anchor = ProjectAnchor();
            var previous = ReloadForEdit(path, true).Licenses;
            var editor = YamlEditor.LoadCompanion(path, "licenses");
            var text = editor.AppendLicenseOverride(rule, catalog: true).ToString();
            var settings = File.Exists(anchor) ? File.ReadAllText(anchor) : "";
            var config = RepoConfig.ParseFile(settings, anchor, skipCatalog: true);
            config.ApplyCatalog(text, previous.OverridesFile ?? RepoConfig.CatalogName);
            var opts = ProfileOptions();
            ConfigMerger.Apply(opts, config, anchor);
            if (!opts.Licenses) throw new ConfigException("License scanning is disabled. Rescan before curating.");
            // Replay the detected license with the active CLI policy, without mutating live occurrences.
            var single = new PackageOccurrence
            {
                Name = item.Name, Ecosystem = item.Ecosystem, ResolvedVersion = item.ResolvedVersion,
                RawLicense = item.License, IsDev = item.IsDev, DependencyContext = item.Relationship,
                ProjectPath = "", InventoryPath = "", Context = "",
            };
            var now = _clock();
            LicenseSummary Evaluate(LicenseConfig cfg) => LicenseInventory.Build([single], opts.FailOnLicense,
                opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly), cfg, opts.DenyLicenses, opts.AllowLicenses, now);
            var before = Evaluate(previous).PolicyViolations is { Count: > 0 };
            var result = Evaluate(config.Licenses);
            var updated = result.Packages.Single();
            if (updated.Curation?.Status != "curated" || updated.License != rule.License)
                throw new ConfigException($"Rule cannot apply ({updated.Curation?.Status}). Review existing rules and dates.");
            var violation = result.PolicyViolations?.FirstOrDefault();
            var verdict = violation?.Reason
                ?? (updated.Allowed ? "excepted" : updated.PolicyExcluded ? "excluded" :
                    opts.FailOnLicense.Count + opts.DenyLicenses.Count == 0 ? "informational" : "compliant");
            var projects = item.Projects?.Count ?? 0;
            var preview = new Preview(settings, text, rule.When, violation is null ? verdict : "BLOCK",
                $"1 package in {projects} {(projects == 1 ? "project" : "projects")} | {updated.Tier} | {(before ? "violation" : "no violation")} -> {verdict}");
            if (_preview is null)
            {
                _curateError = null;
                _curateScroll = 0;
                _preview = preview;
                return;
            }
            if (_preview != preview) throw new ConfigException("Config or policy changed. Preview again before saving.");
            editor.SaveCatalog(path);
            _preview = null;
            StartScan();
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or YamlException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _preview = null;
            _curateError = ex.Message;
        }
    }

    private string RenderCurate(List<string> body, int width, int bodyHeight)
    {
        var item = _curateItem!;
        var package = $"{S(item.Ecosystem)}:{S(item.Name)}@{S(item.ResolvedVersion)}  ({S(item.License)})";
        if (_preview is { } preview)
        {
            // Keep the scope of the override and policy verdict visible while reviewing long values.
            body.Add("Mode: " + (preview.Mode == "always" ? _theme.Warn(preview.Mode) : _theme.Bold(preview.Mode)));
            body.Add("Policy " + (preview.Verdict == "BLOCK" ? _theme.Error(preview.Verdict) : _theme.Bold(preview.Verdict)));
            var lines = new List<string>();
            Wrap(_theme.Bold(package), width, lines);
            Wrap("License: " + S(_curateValues[0]), width, lines);
            Wrap(S(preview.Impact), width, lines);
            Wrap("Catalog: " + S(CatalogPath()), width, lines);
            for (var i = 1; i < CurateFields.Length; ++i)
                if (!string.IsNullOrWhiteSpace(_curateValues[i]))
                    Wrap(CurateFields[i] + ": " + S(_curateValues[i]), width, lines);
            _viewportRows = bodyHeight - body.Count;
            _curateScroll = Math.Clamp(_curateScroll, 0, Math.Max(0, lines.Count - _viewportRows));
            body.AddRange(lines.Skip(_curateScroll).Take(_viewportRows));
            return lines.Count > _viewportRows
                ? _theme.Accent($"Scroll {_curateScroll + 1}-{_curateScroll + _viewportRows}/{lines.Count}")
                : _theme.Dim("Saving starts a new scan.");
        }

        body.Add(_theme.Bold("  " + package));
        body.Add("  Catalog: " + PathTail(CatalogPath(), width - 10));
        if (bodyHeight >= 9) body.Add(item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            ? "  Exact version only. License ID and reason required."
            : "  Verified override (always). Also provide author and reference.");
        var firstField = body.Count;
        for (var i = 0; i < CurateFields.Length; ++i)
        {
            var focused = i == _curateFocus;
            var row = ReviewField(CurateFields[i], _curateValues[i], focused, width);
            body.Add(focused ? _theme.Reverse(row) : row);
        }
        KeepFocusedField(body, firstField, _curateFocus, bodyHeight);
        return _curateError is null ? "" : _theme.Error(S(_curateError));
    }
}
