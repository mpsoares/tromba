using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private enum Profile { Quick, Production, Ci, Licenses, Custom }

    private static readonly string[] ProfileNames = ["Quick scan", "Production triage", "CI policy", "Licenses only", "Custom"];
    private Profile _profile;
    private bool _advanced;
    private int _entryRow;
    private bool Compact => !_advanced && Form.Cursor == 0;
    private string? _previewTarget;
    private string _manifestHint = "";

    // Keep run-only defaults separate from saved fields. Explicit edits win even when set to false.
    private bool ProfileDefault(string id) => !Form.Modified.Contains(id) && _profile switch
    {
        Profile.Production => id is "prod-only" or "exclude-test-projects",
        Profile.Ci => id == "fail-on-unassessed",
        _ => false,
    };

    private bool Checked(string id) => ProfileDefault(id) || Form.Bool(id);

    private ScanOptions ProfileOptions()
    {
        var o = Form.BuildOptions();
        foreach (var field in ConfigForm.Fields.Where(f => ProfileDefault(f.Id)))
        {
            field.Write!(o, true);
            o.ExplicitFlags.Add(field.Flag!);
        }
        o.LicensesOnly = _profile == Profile.Licenses;
        ConfigMerger.ApplyDerivedDefaults(o);
        return o;
    }

    private bool EntryKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Tab or ConsoleKey.UpArrow or ConsoleKey.DownArrow:
                var back = k.Key == ConsoleKey.UpArrow || (k.Key == ConsoleKey.Tab && k.Modifiers.HasFlag(ConsoleModifiers.Shift));
                _entryRow = (_entryRow + (back ? 2 : 1)) % 3;
                return true;
            case ConsoleKey.PageDown:
                _advanced = true;
                return true;
            case ConsoleKey.PageUp:
                return true;
            case ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.Spacebar when _entryRow == 1:
                _profile = (Profile)(((int)_profile + (k.Key == ConsoleKey.LeftArrow ? ProfileNames.Length - 1 : 1)) % ProfileNames.Length);
                return true;
            case ConsoleKey.Enter when _entryRow == 1 && _profile == Profile.Custom:
                _advanced = true;
                return true;
            case ConsoleKey.Enter:
            case ConsoleKey.Spacebar when _entryRow == 2:
                StartScan();
                return true;
            default:
                if (_entryRow != 0 && k.KeyChar is 'm' or 'M')
                {
                    OptInRequiredTrivy();
                    return true;
                }

                return _entryRow != 0 && k.Key != ConsoleKey.Escape;
        }
    }

    private void OptInRequiredTrivy()
    {
        try
        {
            var o = ProfileOptions();
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            if (located.Path is { } path) ConfigMerger.Apply(o, located.Load(), path);
            if (o.RequiredTrivy.Count == 0)
            {
                SetToast("No required Trivy categories configured; press F3 to choose manually.", error: false);
                return;
            }

            var merged = o.Trivy.Concat(o.RequiredTrivy).Distinct(StringComparer.Ordinal).ToList();
            Form["trivy"] = string.Join(",", merged);
            ConfigError = null;
            SetToast($"Enabled Trivy ({Form["trivy"]}) for this run only.", error: false);
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException)
        {
            SetToast(ex.Message, error: true);
        }
    }

    private string ManifestHint()
    {
        var target = Form[ConfigForm.Target].Trim();
        if (_previewTarget == target) return _manifestHint;
        _previewTarget = target;
        try
        {
            var names = Discoverer.Preview(target).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
            _manifestHint = names.Count > 0 ? string.Join(", ", names) : "none in quick check";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _manifestHint = "unavailable";
        }
        return _manifestHint;
    }

    private void RenderEntry(List<string> body, int width)
    {
        string Row(int i, string text) => _entryRow == i ? Selection(text, width) : "  " + text;
        body.Add(Row(0, "Target    " + EditorText(ConfigForm.Target, Form[ConfigForm.Target], _entryRow == 0, width - 15)));
        body.Add(Row(1, $"Profile   ‹ {ProfileNames[(int)_profile]} ›" + (_profile == Profile.Custom ? "   Enter to configure" : "")));
        body.Add(Row(2, "[ Run scan ]"));
        body.Add("");
        body.Add(_theme.Accent(" Effective scan"));
        if (_editing == ConfigForm.Target && _entryRow == 0 && Form.Modified.Contains(ConfigForm.Target))
        {
            body.Add("   Tab to check this target and see its network settings.");
            return;
        }
        body.Add("   Detected   " + S(ManifestHint()));
        try
        {
            var o = ProfileOptions();
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            if (located.Path is { } path) ConfigMerger.Apply(o, located.Load(), path);
            var network = o.Sources.Where(s => !s.StartsWith("local:", StringComparison.OrdinalIgnoreCase)).Concat(o.Enrichments).ToList();
            if (o.Health.Any(HealthKinds.NeedsRegistry)) network.Add("package registries");
            if (o.CheckFeeds) network.Add("private feeds");
            if (o.AllowRestore) network.Add("dotnet restore");
            if (o.Trivy.Count > 0) network.Add(o.Trivy.Contains(ManagedCategories.Containers) ? "trivy DB/registry" : "trivy DB/checks");
            var filters = ReportViews.ScanFilters(o.ToEffectiveOptions()).Predicates();
            body.Add("   Network    " + (network.Count == 0 ? _theme.Dim("offline") : _theme.Bold(S(string.Join(", ", network)))));
            body.Add($"   Restore    {(o.AllowRestore ? "enabled" : "off")}    Cache {(o.CacheEnabled ? "on" : "off")}    Ecosystem {S(o.Ecosystem)}");
            if (o.LicensesOnly)
            {
                body.Add($"   Policy     license tiers {(o.FailOnLicense.Count == 0 ? "none" : S(string.Join(",", o.FailOnLicense)))}" +
                    (o.DenyLicenses.Count > 0 ? $" · deny {S(string.Join(",", o.DenyLicenses))}" : ""));
                body.Add("   Analysis   licenses only · no vulnerability, health or reachability checks");
                body.Add("   Config     " + S(located.Path ?? "repository defaults"));
                body.Add("");
                body.Add(_theme.Dim(" On results, o on an unresolved package writes a license override and rescans."));
                if (HasScanned) body.Add(_theme.Dim(" Esc returns to the last results."));
                return;
            }
            body.Add($"   Policy     {S(o.FailOn)} · {(o.FilterAffectsPolicy ? "scan filters" : "all active")}" +
                (o.FailOnUnassessed ? " · fail if unassessed" : "") + (o.FailOnNewOnly ? " · new only" : ""));
            body.Add($"   Filters    {(filters.Count == 0 ? "none" : S(string.Join(", ", filters)))}");
            body.Add($"   Analysis   licenses {(o.Licenses ? "on" : "off")} · reachability {(o.Reachability ? "on" : "off")} · health {(o.Health.Count == 0 ? "off" : S(string.Join(",", o.Health)))}");
            var missingReq = o.RequiredTrivy.Where(c => !o.Trivy.Contains(c, StringComparer.Ordinal)).ToList();
            if (missingReq.Count > 0)
            {
                body.Add(_theme.Warn($"   Trivy      required: {S(string.Join(",", o.RequiredTrivy))} · press m to opt in for this run"));
            }
            else if (o.Trivy.Count > 0)
            {
                var targets = o.Images.Count + o.ImageArchives.Count;
                body.Add($"   Trivy      {S(string.Join(",", o.Trivy))}{(targets > 0 ? $" · {targets} image target(s)" : "")}");
            }
            body.Add($"   Sources    {S(string.Join(", ", o.Sources))}");
            body.Add("   Config     " + S(located.Path ?? "repository defaults"));
            body.Add("");
            body.Add(_theme.Dim(" F3 opens all options. Profile overrides apply to this run only."));
            if (HasScanned) body.Add(_theme.Dim(" Esc returns to the last results."));
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            body.Add(_theme.Error("   Check options · " + S(ex.Message)));
        }
    }
}
