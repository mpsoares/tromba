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
    private sealed record Preview(string Text, string Impact);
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
        if (_preview is not null) return;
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
        var path = SuppressionPath();
        string? Value(int i) => _curateValues[i].Trim() is { Length: > 0 } v ? v : null;
        try
        {
            var rule = new LicenseOverride($"{item.Ecosystem}:{item.Name}", Value(0) ?? "", Value(1) ?? "", item.ResolvedVersion,
                item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) ? "unknown-only" : "always",
                Value(2), Value(3), Value(4), Value(5));
            if (item.Name.IndexOfAny(['*', '?']) >= 0 || item.ResolvedVersion.Contains('*', StringComparison.Ordinal))
                throw new ConfigException("Select an exact package and version.");
            var editor = YamlEditor.Load(path);
            var previous = RepoConfig.ParseFile(editor.ToString(), path).Licenses;
            var text = editor.AppendLicenseOverride(rule).ToString();
            // Rebuild from explicit UI/CLI choices each time. LastOptions already includes the old config.
            var config = RepoConfig.ParseFile(text, path);
            var opts = ProfileOptions();
            ConfigMerger.Apply(opts, config, path);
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
            var verdict = result.PolicyViolations?.FirstOrDefault()?.Reason
                ?? (updated.Allowed ? "excepted" : updated.PolicyExcluded ? "excluded" :
                    opts.FailOnLicense.Count + opts.DenyLicenses.Count == 0 ? "informational" : "compliant");
            var preview = new Preview(text, $"1 package in {item.Projects?.Count ?? 0} projects | {updated.Tier} | {(before ? "violation" : "no violation")} -> {verdict}");
            if (_preview is null)
            {
                _curateError = null;
                _preview = preview;
                return;
            }
            if (_preview != preview) throw new ConfigException("Config or policy changed. Preview again before saving.");
            editor.Save(path);
            _preview = null;
            StartScan();
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or YamlException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _preview = null;
            _curateError = ex.Message;
        }
    }

    private void RenderCurate(List<string> body, int width)
    {
        var item = _curateItem!;
        body.Add(_theme.Bold($"  {S(item.Ecosystem)}:{S(item.Name)}@{S(item.ResolvedVersion)}  ({S(item.License)})"));
        body.Add(_theme.Dim($"  Config: {S(SuppressionPath())}"));
        body.Add(item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            ? "  Exact version only. License ID and reason required."
            : "  Verified override (always). Also provide author and reference.");
        for (var i = 0; i < CurateFields.Length; ++i)
        {
            var focused = _preview is null && i == _curateFocus;
            var row = $"  {CurateFields[i].PadRight(22, '.')} {EditorText(CurateFields[i], _curateValues[i], focused, width - 26)}";
            body.Add(focused ? _theme.Reverse(row) : row);
        }
        if (_curateError is not null) body.Add(_theme.Error(S(_curateError)));
        if (_preview is not null)
        {
            body.Add(_theme.Accent(S(_preview.Impact)));
            body.Add(_theme.Bold("  Enter to save and rescan, Esc to edit"));
        }
    }
}
