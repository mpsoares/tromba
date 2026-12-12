using System.Xml;
using System.Xml.Linq;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

public static class LicenseTiers
{
    public const string Permissive = "permissive";
    public const string WeakCopyleft = "weak-copyleft";
    public const string StrongCopyleft = "strong-copyleft";
    public const string Unknown = "unknown";

    public static bool IsKnownSpdxId(string id) => !string.IsNullOrWhiteSpace(id) && Builtin.ContainsKey(id.Trim().ToUpperInvariant());

    private static readonly Dictionary<string, string> Builtin = new(StringComparer.Ordinal)
    {
        ["MIT"] = Permissive, ["MIT-0"] = Permissive, ["ISC"] = Permissive, ["BSD-2-CLAUSE"] = Permissive, ["BSD-3-CLAUSE"] = Permissive,
        ["0BSD"] = Permissive, ["APACHE-2.0"] = Permissive, ["UNLICENSE"] = Permissive, ["CC0-1.0"] = Permissive, ["CC-BY-4.0"] = Permissive,
        ["ZLIB"] = Permissive, ["BSL-1.0"] = Permissive, ["WTFPL"] = Permissive, ["BLUEOAK-1.0.0"] = Permissive, ["PYTHON-2.0"] = Permissive,
        ["ARTISTIC-2.0"] = Permissive, ["MS-PL"] = Permissive,

        ["LGPL-2.0"] = WeakCopyleft, ["LGPL-2.0-ONLY"] = WeakCopyleft, ["LGPL-2.0-OR-LATER"] = WeakCopyleft, ["LGPL-2.1"] = WeakCopyleft,
        ["LGPL-2.1-ONLY"] = WeakCopyleft, ["LGPL-2.1-OR-LATER"] = WeakCopyleft, ["LGPL-3.0"] = WeakCopyleft, ["LGPL-3.0-ONLY"] = WeakCopyleft,
        ["LGPL-3.0-OR-LATER"] = WeakCopyleft, ["MPL-2.0"] = WeakCopyleft, ["EPL-1.0"] = WeakCopyleft, ["EPL-2.0"] = WeakCopyleft,
        ["CDDL-1.0"] = WeakCopyleft, ["CDDL-1.1"] = WeakCopyleft, ["CPL-1.0"] = WeakCopyleft, ["MS-RL"] = WeakCopyleft,

        ["GPL-2.0"] = StrongCopyleft, ["GPL-2.0-ONLY"] = StrongCopyleft, ["GPL-2.0-OR-LATER"] = StrongCopyleft, ["GPL-3.0"] = StrongCopyleft,
        ["GPL-3.0-ONLY"] = StrongCopyleft, ["GPL-3.0-OR-LATER"] = StrongCopyleft, ["AGPL-3.0"] = StrongCopyleft, ["AGPL-3.0-ONLY"] = StrongCopyleft,
        ["AGPL-3.0-OR-LATER"] = StrongCopyleft, ["SSPL-1.0"] = StrongCopyleft, ["EUPL-1.1"] = StrongCopyleft, ["EUPL-1.2"] = StrongCopyleft,
        ["OSL-3.0"] = StrongCopyleft, ["CPAL-1.0"] = StrongCopyleft,
    };

    public static bool IsValid(string t) => t is Permissive or WeakCopyleft or StrongCopyleft or Unknown;

    /// <summary>Parses a comma-separated tier list (case-insensitive, empty items skipped); at least one tier is required.</summary>
    public static List<string> ParseList(string raw, string what, Func<string, Exception> error)
    {
        var outList = new List<string>();
        foreach (var part in raw.Split(','))
        {
            var v = part.Trim().ToLowerInvariant();
            if (v.Length == 0)
            {
                continue;
            }

            if (!IsValid(v))
            {
                throw error($"invalid {what} tier \"{v}\"; expected comma-separated list of: permissive, weak-copyleft, strong-copyleft, unknown");
            }

            if (!outList.Contains(v, StringComparer.Ordinal))
            {
                outList.Add(v);
            }
        }

        return outList.Count > 0 ? outList : throw error($"{what} requires at least one tier (permissive, weak-copyleft, strong-copyleft, unknown)");
    }

    /// <summary>Lower = more permissive (OR picks the minimum).</summary>
    private static int PermissiveRank(string t) => t switch { Permissive => 1, WeakCopyleft => 2, StrongCopyleft => 3, _ => 4 };

    /// <summary>Higher = more restrictive (AND picks the maximum; unknown ranks below strong copyleft).</summary>
    public static int RestrictiveRank(string t) => t switch { Permissive => 1, WeakCopyleft => 2, StrongCopyleft => 4, _ => 3 };

    /// <summary>
    /// SPDX expression → tier. OR takes the most permissive branch, AND the most restrictive, WITH classifies the base
    /// license; parentheses nest. Overrides (upper-cased SPDX id → tier) win over the built-in table.
    /// </summary>
    public static string Classify(string? expression, IReadOnlyDictionary<string, string>? overrides = null)
    {
        var clean = (expression ?? "").Trim();
        if (clean.Length == 0 || clean.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) || clean.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase)
            || clean.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase))
        {
            return Unknown;
        }

        return Eval(clean, overrides ?? new Dictionary<string, string>(), 0);
    }

    private static string Eval(string s, IReadOnlyDictionary<string, string> overrides, int depth)
    {
        if (depth > 64)
        {
            return Unknown;
        }

        s = StripOuterParens(s.Trim());
        if (s.Length == 0)
        {
            return Unknown;
        }

        if (SplitTopLevel(s, "OR") is { Count: > 1 } ors)
        {
            return ors.Select(p => Eval(p, overrides, depth + 1)).MinBy(PermissiveRank)!;
        }

        if (SplitTopLevel(s, "AND") is { Count: > 1 } ands)
        {
            return ands.Select(p => Eval(p, overrides, depth + 1)).MaxBy(RestrictiveRank)!;
        }

        var upper = s.ToUpperInvariant();
        var with = upper.IndexOf(" WITH ", StringComparison.Ordinal);
        if (with > 0)
        {
            upper = upper[..with].Trim();
        }

        if (overrides.TryGetValue(upper, out var o) && IsValid(o))
        {
            return o;
        }

        return Builtin.GetValueOrDefault(upper, Unknown);
    }

    private static string StripOuterParens(string s)
    {
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')')
        {
            var depth = 0;
            for (var i = 0; i < s.Length; i++)
            {
                depth += s[i] == '(' ? 1 : s[i] == ')' ? -1 : 0;
                if (depth == 0 && i < s.Length - 1)
                {
                    return s;
                }
            }

            s = s[1..^1].Trim();
        }

        return s;
    }

    private static List<string> SplitTopLevel(string s, string op)
    {
        var parts = new List<string>();
        var needle = " " + op + " ";
        var depth = 0;
        var start = 0;
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '(') depth++;
            else if (s[i] == ')' && depth > 0) depth--;
            if (depth == 0 && string.Compare(s, i, needle, 0, needle.Length, StringComparison.OrdinalIgnoreCase) == 0)
            {
                parts.Add(s[start..i].Trim());
                start = i + needle.Length;
                i = start - 1;
            }
        }

        parts.Add(s[start..].Trim());
        return parts;
    }

    /// <summary>Map a legacy nuspec &lt;licenseUrl&gt; to an SPDX id when it is a well-known license endpoint.</summary>
    public static string? MapLicenseUrl(string? raw)
    {
        var u = (raw ?? "").Trim().ToLowerInvariant();
        if (u.Length == 0)
        {
            return null;
        }

        var cut = u.IndexOfAny(['?', '#']);
        if (cut >= 0)
        {
            u = u[..cut];
        }

        u = u.TrimEnd('/');
        var nugetIdx = u.IndexOf("licenses.nuget.org/", StringComparison.Ordinal);
        if (nugetIdx >= 0)
        {
            var expr = raw!.Trim()[(nugetIdx + "licenses.nuget.org/".Length)..];
            var end = expr.IndexOfAny(['?', '#', '/']);
            expr = Uri.UnescapeDataString(end >= 0 ? expr[..end] : expr).Trim();
            return expr.Length > 0 ? expr : null;
        }

        return u switch
        {
            _ when u.Contains("opensource.org/licenses/mit", StringComparison.Ordinal) || u.EndsWith("/mit-license.php", StringComparison.Ordinal) => "MIT",
            _ when u.Contains("apache.org/licenses/license-2.0", StringComparison.Ordinal) || u.Contains("opensource.org/licenses/apache-2.0", StringComparison.Ordinal) => "Apache-2.0",
            _ when u.Contains("opensource.org/licenses/bsd-3-clause", StringComparison.Ordinal) => "BSD-3-Clause",
            _ when u.Contains("opensource.org/licenses/bsd-2-clause", StringComparison.Ordinal) => "BSD-2-Clause",
            _ when u.Contains("mozilla.org/en-us/mpl/2.0", StringComparison.Ordinal) || u.Contains("mozilla.org/mpl/2.0", StringComparison.Ordinal) => "MPL-2.0",
            _ when u.Contains("gnu.org/licenses/lgpl-3.0", StringComparison.Ordinal) => "LGPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/lgpl-2.1", StringComparison.Ordinal) => "LGPL-2.1-only",
            _ when u.Contains("gnu.org/licenses/agpl-3.0", StringComparison.Ordinal) => "AGPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/gpl-3.0", StringComparison.Ordinal) => "GPL-3.0-only",
            _ when u.Contains("gnu.org/licenses/gpl-2.0", StringComparison.Ordinal) => "GPL-2.0-only",
            _ => null,
        };
    }

    /// <summary>License from the first readable local .nuspec candidate (zero network). Null when none is available.</summary>
    public static string? ReadNuspecLicense(IReadOnlyList<string> candidates)
    {
        foreach (var path in candidates)
        {
            XDocument doc;
            try
            {
                if (!File.Exists(path))
                {
                    continue;
                }

                using var stream = File.OpenRead(path);
                using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
                doc = XDocument.Load(reader);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
            {
                continue;
            }

            var meta = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "metadata");
            var lic = meta?.Elements().FirstOrDefault(e => e.Name.LocalName == "license");
            if (lic is not null)
            {
                var val = lic.Value.Trim();
                if (string.Equals((string?)lic.Attribute("type"), "file", StringComparison.OrdinalIgnoreCase))
                {
                    return val.Length > 0 ? "SEE LICENSE IN " + val : "SEE LICENSE FILE";
                }

                if (val.Length > 0)
                {
                    return val;
                }
            }

            return MapLicenseUrl(meta?.Elements().FirstOrDefault(e => e.Name.LocalName == "licenseUrl")?.Value);
        }

        return null;
    }
}

public static class LicenseInventory
{
    /// <summary>
    /// Annotates occurrences with License/LicenseTier (in place) and builds the deduplicated inventory plus --fail-on-license
    /// violations. Allow-listed packages never violate; dev-only packages are skipped when <paramref name="ignoreDev"/>.
    /// </summary>
    public static LicenseSummary Build(IReadOnlyList<PackageOccurrence> occurrences, IReadOnlyCollection<string> failOnTiers, bool ignoreDev, LicenseConfig? cfg)
    {
        var overrides = (cfg?.Tiers ?? []).ToDictionary(t => t.Key.Trim().ToUpperInvariant(), t => t.Value.Trim().ToLowerInvariant(), StringComparer.Ordinal);
        var allow = cfg?.Allow ?? [];
        var nuspecCache = new Dictionary<string, string?>(StringComparer.Ordinal);
        var agg = new Dictionary<(string, string, string), (LicenseInventoryItemBuilder B, HashSet<string> Projects)>();
        var order = new List<(string, string, string)>();

        foreach (var o in occurrences)
        {
            var raw = o.RawLicense;
            if (raw is null && o.NuspecCandidates is { Count: > 0 } cands)
            {
                var key = $"{o.Name.ToLowerInvariant()}/{o.ResolvedVersion.ToLowerInvariant()}";
                if (!nuspecCache.TryGetValue(key, out raw))
                {
                    nuspecCache[key] = raw = LicenseTiers.ReadNuspecLicense(cands);
                }
            }

            var license = string.IsNullOrWhiteSpace(raw) ? "UNKNOWN" : raw.Trim();
            var tier = LicenseTiers.Classify(license, overrides);
            o.License = license;
            o.LicenseTier = tier;

            var k = (o.Ecosystem, o.Name, o.ResolvedVersion);
            if (!agg.TryGetValue(k, out var a))
            {
                var (allowed, reason) = MatchAllow(o.Ecosystem, o.Name, allow);
                a = (new LicenseInventoryItemBuilder(o.Ecosystem, o.Name, o.ResolvedVersion, license, tier, o.DependencyContext, allowed, reason), new HashSet<string>(StringComparer.Ordinal));
                agg[k] = a;
                order.Add(k);
            }

            var b = a.B;
            if (o.DependencyContext == DependencyRelationships.Direct) b.Relationship = DependencyRelationships.Direct;
            if (o.IsDev is { } dev)
            {
                b.HasDev = true;
                b.AllDev &= dev;
            }
            else
            {
                b.AllDev = false;
            }

            if (o.ProjectPath.Length > 0) a.Projects.Add(o.ProjectPath);
        }

        var failSet = failOnTiers.Select(t => t.Trim().ToLowerInvariant()).Where(LicenseTiers.IsValid).ToHashSet(StringComparer.Ordinal);
        var items = order.Select(k => agg[k]).Select(a => a.B.Build(a.Projects.Order(StringComparer.Ordinal).ToList()))
            .OrderByDescending(i => LicenseTiers.RestrictiveRank(i.Tier)).ThenBy(i => i.Ecosystem, StringComparer.Ordinal)
            .ThenBy(i => i.Name, StringComparer.Ordinal).ThenBy(i => i.ResolvedVersion, StringComparer.Ordinal).ToList();

        var summary = new LicenseSummary { Packages = items, TotalPackages = items.Count };
        var violations = new List<LicenseViolation>();
        foreach (var i in items)
        {
            switch (i.Tier)
            {
                case LicenseTiers.Permissive: summary.ByTier.Permissive++; break;
                case LicenseTiers.WeakCopyleft: summary.ByTier.WeakCopyleft++; break;
                case LicenseTiers.StrongCopyleft: summary.ByTier.StrongCopyleft++; break;
                default: summary.ByTier.Unknown++; break;
            }

            if (failSet.Contains(i.Tier) && !i.Allowed && !(ignoreDev && i.IsDev == true))
            {
                violations.Add(new LicenseViolation { Ecosystem = i.Ecosystem, Package = i.Name, ResolvedVersion = i.ResolvedVersion, License = i.License, Tier = i.Tier, Projects = i.Projects });
            }
        }

        summary.PolicyViolations = violations.Count > 0 ? violations : null;
        return summary;
    }

    private static (bool, string?) MatchAllow(string eco, string name, IEnumerable<LicenseAllowRule> rules)
    {
        foreach (var r in rules)
        {
            var pat = r.Package.Trim();
            if (pat.Length == 0)
            {
                continue;
            }

            var colon = pat.IndexOf(':', StringComparison.Ordinal);
            var match = colon > 0
                ? string.Equals(eco, pat[..colon].Trim(), StringComparison.OrdinalIgnoreCase) && string.Equals(name, pat[(colon + 1)..].Trim(), StringComparison.OrdinalIgnoreCase)
                : string.Equals(name, pat, StringComparison.OrdinalIgnoreCase);
            if (match)
            {
                return (true, string.IsNullOrWhiteSpace(r.Reason) ? null : r.Reason.Trim());
            }
        }

        return (false, null);
    }

    private sealed class LicenseInventoryItemBuilder(string eco, string name, string version, string license, string tier, string relationship, bool allowed, string? reason)
    {
        public string Relationship { get; set; } = relationship;
        public bool HasDev { get; set; }
        public bool AllDev { get; set; } = true;

        public LicenseInventoryItem Build(List<string> projects) => new()
        {
            Ecosystem = eco,
            Name = name,
            ResolvedVersion = version,
            License = license,
            Tier = tier,
            Relationship = Relationship,
            IsDev = HasDev ? AllDev : null,
            Projects = projects.Count > 0 ? projects : null,
            Allowed = allowed,
            AllowReason = reason,
        };
    }
}
