using System.Security.Cryptography;
using System.Text;
using Tromba.Model;

namespace Tromba.Engine;

/// <summary>Scan options define the gate. Changing a view never redefines that gate or changes the evidence.</summary>
public static class ReportViews
{
    public static FilterOptions ScanFilters(EffectiveOptions o) => new()
    {
        Severities = o.Severities ?? [],
        MinSeverity = o.MinSeverity,
        FixableOnly = o.FixableOnly,
        UnfixableOnly = o.UnfixableOnly,
        ProdOnly = o.ProdOnly,
        ExcludeOptional = o.ExcludeOptional,
        ExcludeTestProjects = o.ExcludeTestProjects,
        QuickWinsOnly = o.QuickWinsOnly,
        DirectOnly = o.DirectOnly,
        KevOnly = o.KevOnly,
        MinEpss = o.MinEpss,
        HideUnreachable = o.HideUnreachable,
    };

    internal static string Identity(ReportMetadata m)
    {
        var input = new StringBuilder().Append(m.TargetPath).Append('\0').Append(m.SourceRevision).Append('\0').Append(m.AdvisorySource).Append('\0');
        foreach (var f in m.AssessedFiles.OrderBy(f => f.Path, StringComparer.Ordinal))
            input.Append(f.Path).Append('\0').Append(f.Sha256).Append('\0');
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(input.ToString()));
        return m.ScanTimestamp + "/" + Convert.ToHexStringLower(hash.AsSpan(0, 12));
    }

    internal static void Evaluate(AssessmentReport report, IReadOnlyList<Finding> active)
    {
        var m = report.Metadata;
        var o = m.EffectiveOptions;
        var filters = ScanFilters(o);
        var predicates = filters.Predicates();
        var visible = FindingSorter.Sort(FindingFilter.Apply(active, filters), o.Sort);
        report.Findings = visible;
        report.Metrics = MetricsCalculator.Compute(visible, active.Count, o.Reachability);
        m.ReportView = Describe(active.Count, visible.Count, predicates);
        m.PolicyDecision = PolicyEvaluator.Decide(report.AssessmentStatus, o.FilterAffectsPolicy ? visible : active, report.Coverage, new PolicyOptions
        {
            FailOn = o.FailOn,
            FailOnUnknown = o.FailOnUnknown,
            FailOnFixableOnly = o.FailOnFixableOnly,
            IgnoreDevInPolicy = o.IgnoreDevInPolicy,
            FailOnUnassessed = o.FailOnUnassessed,
            MinCoverage = o.MinCoverage,
            FailOnKev = o.FailOnKev,
            FailOnEpss = o.FailOnEpss,
            FailOnNewOnly = o.FailOnNewOnly,
            IgnoreUnreachableInPolicy = o.IgnoreUnreachableInPolicy,
        }, o.FilterAffectsPolicy ? predicates : [], report.Licenses?.PolicyViolations?.Count ?? 0, report.Health?.PolicyViolations?.Count ?? 0);
        report.PolicyStatus = m.PolicyDecision.Status;
    }

    private static ReportView Describe(int total, int visible, IReadOnlyList<string> filters, string? splitKey = null) =>
        new(splitKey is not null ? "split" : filters.Count > 0 || total != visible ? "filtered" : "full",
            total, visible, filters, splitKey);

    public static AssessmentReport Project(AssessmentReport source, List<Finding> visible, int total,
        IReadOnlyList<string> filters, string? splitKey = null)
    {
        var r = source.ShallowClone();
        r.Metadata = source.Metadata.ShallowClone();
        r.Metadata.ReportView = Describe(total, visible.Count, filters, splitKey);
        r.Findings = visible;
        r.Metrics = MetricsCalculator.Compute(visible, total, source.Metadata.EffectiveOptions.Reachability);
        return r;
    }
}
