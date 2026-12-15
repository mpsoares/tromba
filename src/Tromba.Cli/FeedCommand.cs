using System.Text;
using Tromba.Discovery;
using Tromba.Feeds;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

internal static class FeedCommand
{
    private const string Usage = """
        Usage
          tromba feeds check [target] [--json] [--since <base-directory>]
          tromba feeds requests [target] [--format markdown] [--include-fixes --source <local:path|osv|ghsa>]
          Common: [--exclude-path <glob>] [--config <path> | --no-config]

        exclude_paths from tromba.yaml / .tromba.yaml apply, as in scan.

        Set TROMBA_NUGET_FEED (one or two comma-separated URLs) and/or TROMBA_NPM_FEED.
        Provide corresponding TROMBA_NUGET_TOKEN and TROMBA_NPM_TOKEN through the environment.
        Only --include-fixes queries an advisory source. No package manager is run.
        """;

    internal static async Task<int> RunAsync(List<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        if (args.Contains("--help"))
        {
            await stdout.WriteLineAsync(Usage);
            return 0;
        }
        var requests = args.FirstOrDefault() == "requests";
        bool json = false, fixes = false, noConfig = false;
        string? target = null, since = null, source = null, configPath = null;
        var excludePaths = new List<string>();
        async Task<int> Invalid()
        {
            await stderr.WriteLineAsync(Usage);
            return 2;
        }
        if (!requests && args.FirstOrDefault() != "check") return await Invalid();
        for (int i = 1; i < args.Count; i++)
        {
            switch (args[i])
            {
                case "--json" when !requests: json = true; break;
                case "--since" when !requests && i + 1 < args.Count: since = args[++i]; break;
                case "--format" when requests && i + 1 < args.Count && args[i + 1] == "markdown": i++; break;
                case "--include-fixes" when requests: fixes = true; break;
                case "--source" when requests && i + 1 < args.Count: source = args[++i]; break;
                case "--exclude-path" when i + 1 < args.Count: excludePaths.AddRange(args[++i].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)); break;
                case "--config" when i + 1 < args.Count: configPath = args[++i]; break;
                case "--no-config": noConfig = true; break;
                default:
                    if (args[i].StartsWith('-') || target is not null) return await Invalid();
                    target = args[i];
                    break;
            }
        }
        if (fixes != (source is not null) || (source is not (null or "osv" or "ghsa")
            && !(source.StartsWith("local:", StringComparison.Ordinal) && source.Length > 6))) return await Invalid();
        try
        {
            // Path exclusions are a target boundary, shared with scan: --exclude-path plus the repository config.
            if (!noConfig)
            {
                var located = Config.RepoConfig.Locate(target ?? ".", configPath);
                foreach (var w in located.Warnings) await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(w)}");
                if (located.Path is not null && Config.RepoConfig.LoadFile(located.Path).ExcludePaths is { } configured)
                    excludePaths.AddRange(configured);
            }
            var exclusions = excludePaths.Distinct(StringComparer.Ordinal).ToList();
            DiscoveryResult Read(string path) => Discoverer.DiscoverAndParse(new DiscoveryOptions { Target = path, ExcludePaths = exclusions, CancellationToken = ct });
            var disc = Read(target ?? ".");
            DiscoveryResult? baseline = null;
            if (since is not null)
            {
                try { baseline = Read(since); }
                catch (Exception ex) when (ex is TargetException or IOException or UnauthorizedAccessException) { baseline = new DiscoveryResult(); }
            }
            var report = await FeedCheck.RunAsync(disc, deps, ct, baseline);
            if (report.Skipped.Any(s => s.Reason == "base-incomplete-full-check"))
                await stderr.WriteLineAsync("Base inventory unavailable or incomplete. Checked the full current inventory.");
            if (source is not null) await FeedRemediation.IncludeFixesAsync(report, disc.Occurrences, source, deps, ct);
            if (requests && report.ExitCode == 2) await stderr.WriteAsync(report.Render());
            await stdout.WriteAsync(requests ? Requests(report, deps) : json ? JsonReport.SerializeFeeds(report) + "\n" : report.Render());
            return report.ExitCode;
        }
        catch (Config.ConfigException ex)
        {
            await stderr.WriteLineAsync($"error: {TerminalText.Sanitize(ex.Message)}");
            return 2;
        }
        catch (Exception ex) when (ex is TargetException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            await stderr.WriteLineAsync("Cannot read the target or write the feed report.");
            return 2;
        }
    }

    private static string Requests(FeedReport report, ScanDependencies deps)
    {
        var b = new StringBuilder("# Private feed approval requests\n\n");
        var entries = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        void Add(FeedItem p, string version, string reason)
        {
            var count = (deps.GetEnvironmentVariable(p.Ecosystem == Tromba.Model.Ecosystems.NuGet ? "TROMBA_NUGET_FEED" : "TROMBA_NPM_FEED") ?? "").Split(',', StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal).Count();
            var feeds = string.Join(", ", Enumerable.Range(1, count).Select(i => FormattableString.Invariant($"{p.Ecosystem}-{i}")));
            var heading = ReportText.Md($"{p.Ecosystem} | {p.Name}@{version} | {feeds}");
            if (!entries.TryGetValue(heading, out var lines)) entries[heading] = lines = new(StringComparer.Ordinal);
            foreach (var l in p.Locations)
                lines.Add(ReportText.Md($"{reason} | {l.Project} | {l.Context} | {string.Join(" > ", l.Path ?? [])}"));
        }

        foreach (var p in report.Packages.Where(p => p.Status == "missing")) Add(p, p.Version, "Current dependency");
        foreach (var f in report.Fixes.Where(f => f.Reason == "approval-required" && f.Published is not null))
        {
            var p = report.Packages.FirstOrDefault(x => x.Name == f.Name && x.Ecosystem == f.Ecosystem && x.Version == f.Installed);
            if (p is not null) Add(p, f.Published!, "Proposed vulnerability fix");
        }
        if (entries.Count == 0) b.Append("No confirmed missing versions.\n");
        foreach (var (key, lines) in entries)
        {
            b.Append("## ").Append(key).Append("\n\n");
            foreach (var line in lines) b.Append("- ").Append(line).Append('\n');
            b.Append('\n');
        }
        return b.ToString();
    }
}
