using System.Globalization;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

public sealed record SuppressionOutcome(List<Finding> Active, List<SuppressedFinding> Suppressed, List<ExpiredSuppression> Expired)
{
    public IReadOnlyList<SuppressionDecision> Decisions { get; init; } = [];
}

/// <summary>Time-bounded suppressions: active through the UTC end of <c>expires</c>; expired rules warn and suppress nothing.</summary>
public static class Suppressions
{
    public static SuppressionOutcome Apply(IReadOnlyList<Finding> findings, IReadOnlyList<SuppressionRule> rules, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var decisions = new List<SuppressionDecision>(rules.Count);
        var active = new List<(SuppressionRule Rule, SuppressionDecision Decision)>();
        var expired = new List<ExpiredSuppression>();
        foreach (var r in rules)
        {
            var exp = r.Expires.Trim();
            var id = r.Id.Trim();
            var pkg = string.IsNullOrWhiteSpace(r.Package) ? null : r.Package.Trim();
            var decision = new SuppressionDecision(id, pkg,
                string.IsNullOrWhiteSpace(r.Kind) ? "risk-accepted" : r.Kind.Trim().ToLowerInvariant(),
                r.Reason.Trim(), string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim(), exp,
                DateOnly.TryParseExact(exp, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)
                    ? end.DayNumber - today.DayNumber : null);
            decisions.Add(decision);
            if (decision.Expired)
            {
                expired.Add(new ExpiredSuppression
                {
                    Id = id,
                    Package = pkg,
                    Reason = r.Reason.Trim(),
                    Author = string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim(),
                    Expires = exp,
                    Message = pkg is null
                        ? $"suppression for {id} expired on {exp} and is no longer suppressing findings"
                        : $"suppression for {id} (package {pkg}) expired on {exp} and is no longer suppressing findings",
                });
                continue;
            }

            active.Add((r, decision));
        }

        expired = expired.OrderBy(e => e.Expires, StringComparer.Ordinal).ThenBy(e => e.Id, StringComparer.Ordinal).ThenBy(e => e.Package ?? "", StringComparer.Ordinal).ToList();
        if (active.Count == 0)
        {
            return new SuppressionOutcome([.. findings], [], expired) { Decisions = decisions };
        }

        var kept = new List<Finding>();
        var suppressed = new List<SuppressedFinding>();
        foreach (var f in findings)
        {
            var (rule, applied) = active.FirstOrDefault(r => Matches(r.Rule, f));
            if (rule is null)
            {
                kept.Add(f);
                continue;
            }

            applied.Matches.Add(f);
            suppressed.Add(new SuppressedFinding
            {
                Finding = f,
                RuleId = rule.Id.Trim(),
                Package = string.IsNullOrWhiteSpace(rule.Package) ? null : rule.Package.Trim(),
                Kind = string.IsNullOrWhiteSpace(rule.Kind) ? null : rule.Kind.Trim().ToLowerInvariant(),
                Reason = rule.Reason.Trim(),
                Author = string.IsNullOrWhiteSpace(rule.Author) ? null : rule.Author.Trim(),
                Expires = rule.Expires.Trim(),
            });
        }

        return new SuppressionOutcome(kept, suppressed, expired) { Decisions = decisions };
    }

    /// <summary>id matches advisory id or any alias (case-insensitive); optional package is "name" or "ecosystem:name".</summary>
    internal static bool Matches(SuppressionRule r, Finding f)
    {
        var id = r.Id.Trim();
        if (id.Length == 0)
        {
            return false;
        }

        if (!string.Equals(f.Advisory.Id, id, StringComparison.OrdinalIgnoreCase)
            && !f.Advisory.Aliases.Any(a => string.Equals(a.Trim(), id, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var pkg = r.Package?.Trim() ?? "";
        if (pkg.Length == 0)
        {
            return true;
        }

        var colon = pkg.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0)
        {
            return string.Equals(f.Package.Ecosystem, pkg[..colon].Trim(), StringComparison.OrdinalIgnoreCase)
                   && string.Equals(f.Package.Name, pkg[(colon + 1)..].Trim(), StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(f.Package.Name, pkg, StringComparison.OrdinalIgnoreCase);
    }
}
