using Tromba.Model;

namespace Tromba.Advisory;

public sealed record RawSeverity(string Type, string Score, string? Source);

public sealed record RawRangeEvent(string? Introduced, string? Fixed, string? LastAffected, string? Limit);

public sealed record RawRange(string Type, IReadOnlyList<RawRangeEvent> Events);

public sealed class RawAffected
{
    public string Ecosystem { get; init; } = "";
    public string PackageName { get; init; } = "";
    public IReadOnlyList<string> Versions { get; init; } = [];
    public IReadOnlyList<RawRange> Ranges { get; init; } = [];
    /// <summary>GHSA vulnerable_version_range expression (e.g. "&gt;= 1.0.0, &lt; 1.2.3", "&gt;= 1.0.0"), when provided.</summary>
    public string? VulnerableVersionRange { get; init; }
    public IReadOnlyList<RawSeverity> Severity { get; init; } = [];
    public string? DatabaseSeverity { get; init; }
    public string? EcosystemSeverity { get; init; }
    public string? DatabaseSource { get; init; }
    /// <summary>
    /// Vulnerable functions/symbols published for this package, when the source carries them (OSV
    /// <c>ecosystem_specific.imports[].symbols</c> / <c>affected_functions</c> / <c>vulnerable_functions</c>,
    /// GHSA <c>vulnerabilities[].vulnerable_functions</c>). Empty for the vast majority of NuGet/npm advisories.
    /// </summary>
    public IReadOnlyList<string> VulnerableSymbols { get; init; } = [];
}

/// <summary>Hydrated advisory with full provenance.</summary>
public sealed class AdvisoryRecord
{
    public required string Id { get; init; }
    public List<string> Aliases { get; set; } = [];
    public string Summary { get; set; } = "";
    public string Details { get; set; } = "";
    public string? Published { get; set; }
    public string? Modified { get; set; }
    public List<AdvisoryReference> References { get; set; } = [];
    public List<RawSeverity> Severity { get; set; } = [];
    public string? DatabaseSeverity { get; set; }
    public string? DatabaseSource { get; set; }
    public List<RawAffected> Affected { get; set; } = [];
    public string RetrievedAt { get; set; } = "";
}

public sealed class QueryResult
{
    /// <summary>Queried coordinate → sorted active advisory ids.</summary>
    public Dictionary<PackageCoordinate, List<string>> Matches { get; } = [];
    /// <summary>Active advisory id → record.</summary>
    public Dictionary<string, AdvisoryRecord> Advisories { get; } = new(StringComparer.Ordinal);
    public int WithdrawnFiltered { get; set; }
    /// <summary>Some, but not all, requests/inputs failed.</summary>
    public bool Partial { get; set; }
    /// <summary>Nothing succeeded.</summary>
    public bool Failed { get; set; }
    public List<OperationalError> OperationalErrors { get; } = [];
}

public interface IAdvisoryProvider
{
    string Name { get; }

    Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken);
}
