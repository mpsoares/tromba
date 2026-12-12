using System.Text.Json;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Engine;

public sealed class BaselineException : Exception
{
    public BaselineException()
    {
    }

    public BaselineException(string message) : base(message)
    {
    }

    public BaselineException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The fields of a prior report that baseline comparison needs (tolerant of extra/missing optional fields).</summary>
public sealed record BaselineFinding(string AdvisoryId, string Ecosystem, string Package, string ResolvedVersion, string Severity, IReadOnlyList<string> Projects, bool KnownExploited);

public static class Baseline
{
    public static List<BaselineFinding> Load(string path)
    {
        ReadOnlyMemory<byte> raw;
        try
        {
            raw = FileUtil.ReadStripped(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BaselineException($"read baseline \"{path}\": {ex.Message}", ex);
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(raw, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new BaselineException($"malformed baseline JSON \"{path}\": {ex.Message}", ex);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("findings", out var findings))
            {
                throw new BaselineException($"invalid baseline report \"{path}\": missing 'findings' array");
            }

            if (!root.TryGetProperty("metadata", out var md) || md.ValueKind != JsonValueKind.Object)
            {
                throw new BaselineException($"invalid baseline report \"{path}\": missing 'metadata' object");
            }

            if (findings.ValueKind != JsonValueKind.Array)
            {
                throw new BaselineException($"invalid baseline report \"{path}\": 'findings' must be a JSON array");
            }

            var list = new List<BaselineFinding>();
            foreach (var f in findings.EnumerateArray())
            {
                JsonUtil.TryObject(f, "advisory", out var adv);
                JsonUtil.TryObject(f, "package", out var pkg);
                JsonUtil.TryObject(f, "severity", out var sev);
                JsonUtil.TryObject(f, "threatIntel", out var ti);
                var projects = new List<string>();
                if (f.ValueKind == JsonValueKind.Object && f.TryGetProperty("locations", out var locs) && locs.ValueKind == JsonValueKind.Array)
                {
                    projects.AddRange(locs.EnumerateArray().Select(l => JsonUtil.Str(l, "projectPath")));
                }

                var id = JsonUtil.Str(adv, "id");
                if (id.Trim().Length == 0)
                {
                    throw new BaselineException($"invalid baseline report \"{path}\": finding without advisory.id");
                }

                list.Add(new BaselineFinding(id, JsonUtil.Str(pkg, "ecosystem"), JsonUtil.Str(pkg, "name"), JsonUtil.Str(pkg, "resolvedVersion"),
                    JsonUtil.Str(sev, "normalized"), projects, JsonUtil.Bool(ti, "knownExploited")));
            }

            return list;
        }
    }

    /// <summary>
    /// Classifies findings as new/existing by composite keys (advisoryId, ecosystem, package, version, projectPath), flags
    /// existing findings that newly entered CISA KEV, and lists baseline findings that are gone.
    /// </summary>
    public static BaselineSummary Apply(IReadOnlyList<Finding> current, IReadOnlyList<BaselineFinding> baseline, string baselinePath)
    {
        var baseKeys = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var bf in baseline)
        {
            foreach (var k in Keys(bf.AdvisoryId, bf.Ecosystem, bf.Package, bf.ResolvedVersion, bf.Projects))
            {
                baseKeys[k] = (baseKeys.TryGetValue(k, out var prev) && prev) || bf.KnownExploited;
            }
        }

        var summary = new BaselineSummary { BaselinePath = baselinePath };
        var currentKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in current)
        {
            var keys = Keys(f.Advisory.Id, f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, f.Locations.Select(l => l.ProjectPath).ToList());
            var allExisting = keys.Count > 0;
            var wasKev = false;
            foreach (var k in keys)
            {
                currentKeys.Add(k);
                if (baseKeys.TryGetValue(k, out var kev))
                {
                    wasKev |= kev;
                }
                else
                {
                    allExisting = false;
                }
            }

            if (allExisting)
            {
                f.BaselineStatus = "existing";
                summary.ExistingCount++;
                if (f.ThreatIntel?.KnownExploited == true && !wasKev)
                {
                    f.NewlyKev = true;
                    summary.NewlyKevCount++;
                }
            }
            else
            {
                f.BaselineStatus = "new";
                summary.NewCount++;
            }
        }

        var resolved = baseline
            .Where(bf => !Keys(bf.AdvisoryId, bf.Ecosystem, bf.Package, bf.ResolvedVersion, bf.Projects).Any(currentKeys.Contains))
            .Select(bf => new ResolvedFindingSummary
            {
                AdvisoryId = bf.AdvisoryId,
                Ecosystem = bf.Ecosystem,
                Package = bf.Package,
                ResolvedVersion = bf.ResolvedVersion,
                Severity = bf.Severity,
                Projects = bf.Projects.Where(p => p.Length > 0).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList() is { Count: > 0 } ps ? ps : null,
            })
            .OrderBy(r => r.AdvisoryId, StringComparer.Ordinal).ThenBy(r => r.Ecosystem, StringComparer.Ordinal)
            .ThenBy(r => r.Package, StringComparer.Ordinal).ThenBy(r => r.ResolvedVersion, StringComparer.Ordinal)
            .ToList();
        summary.ResolvedCount = resolved.Count;
        summary.ResolvedFindings = resolved.Count > 0 ? resolved : null;
        return summary;
    }

    internal static List<string> Keys(string advisoryId, string ecosystem, string package, string version, IReadOnlyList<string> projects)
    {
        var eco = ecosystem.Trim().ToLowerInvariant();
        var name = package.Trim();
        if (string.Equals(ecosystem.Trim(), Ecosystems.NuGet, StringComparison.OrdinalIgnoreCase))
        {
            name = name.ToLowerInvariant();
        }

        var prefix = $"{advisoryId.Trim().ToUpperInvariant()}|{eco}|{name}|{version.Trim()}|";
        if (projects.Count == 0)
        {
            return [prefix];
        }

        return projects.Select(p => prefix + p.Trim().Replace('\\', '/')).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
    }
}
