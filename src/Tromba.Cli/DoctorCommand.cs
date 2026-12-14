using System.Text;
using System.Text.Json;
using Tromba.Managed;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba doctor --trivy [--trivy-path &lt;abs-path&gt;] [--json]</c>: checks managed Trivy binary resolution and version
/// compatibility without running a scan, pulling images, installing tools, or verifying registry credentials.
/// </summary>
internal static class DoctorCommand
{
    public const string Help = """
        tromba doctor - check external scanner readiness without running a scan

        USAGE
          tromba doctor --trivy [--trivy-path <abs-path>] [--json]

        OPTIONS
          --trivy                 Check managed Trivy binary resolution and version compatibility
          --trivy-path <path>     Explicit absolute path to the trivy executable (never relative)
          --json                  Output machine-readable JSON
          -h, --help              Show this help

        NOTES
          Doctor runs only 'trivy --version --format json' from a controlled working directory with a
          scrubbed environment. It does NOT scan files, pull images, install/update Trivy, download
          vulnerability databases, or verify registry credentials. Registry access and DB freshness
          remain unknown until an actual managed scan runs.

        EXIT CODES
          0  compatible Trivy executable resolved and verified
          2  usage error, missing/untrusted executable, or incompatible Trivy version

        """;

    private const string UnknownsNote =
        "Doctor does not scan files, pull images, auto-install Trivy, download DBs, or test registry credentials. Registry reachability and DB freshness for your target are unknown until a scan runs.";

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        bool checkTrivy = false;
        bool json = false;
        string? trivyPath = null;

        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;

            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--trivy":
                    if (eq > 0)
                    {
                        return await Usage(stderr, "--trivy in 'doctor' is a flag and takes no value").ConfigureAwait(false);
                    }

                    checkTrivy = true;
                    break;
                case "--trivy-path":
                    trivyPath = Value();
                    if (string.IsNullOrWhiteSpace(trivyPath))
                    {
                        return await Usage(stderr, "--trivy-path requires an absolute executable path").ConfigureAwait(false);
                    }

                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return await Usage(stderr, $"unknown argument \"{a}\"").ConfigureAwait(false);
            }
        }

        if (!checkTrivy)
        {
            return await Usage(stderr, "specify a check to run (currently supported: --trivy)").ConfigureAwait(false);
        }

        TrivyScanner scanner;
        if (deps.ManagedScannerFactory is { } factory)
        {
            var opts = new ScanOptions { Trivy = [ManagedCategories.Secrets], TrivyPath = trivyPath };
            scanner = factory(opts, _ => { }) as TrivyScanner ?? new TrivyScanner(getEnv: deps.GetEnvironmentVariable);
        }
        else
        {
            scanner = new TrivyScanner(getEnv: deps.GetEnvironmentVariable);
        }

        TrivyProbeResult probe;
        try
        {
            probe = await scanner.EnsureProbedAsync(trivyPath, targetRoot: null, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: doctor cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (json)
        {
            await stdout.WriteAsync(FormatJson(probe)).ConfigureAwait(false);
        }
        else
        {
            await stdout.WriteAsync(FormatText(probe)).ConfigureAwait(false);
        }

        return probe.Ok ? ExitCodes.Ok : ExitCodes.OperationalError;
    }

    private static string FormatText(TrivyProbeResult p)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{ToolInfo.Name} doctor --trivy");
        sb.AppendLine($"  Status:              {(p.Ok ? "ok (compatible)" : "failed")}");
        sb.AppendLine($"  Minimum supported:   {TrivyProbe.MinimumSupportedVersion}");
        if (!string.IsNullOrEmpty(p.ExecutablePath))
        {
            sb.AppendLine($"  Executable:          {TerminalText.Sanitize(p.ExecutablePath)}");
        }

        if (!string.IsNullOrEmpty(p.Version))
        {
            sb.AppendLine($"  Detected version:    {TerminalText.Sanitize(p.Version)}");
        }

        if (p.Metadata is { } md)
        {
            sb.AppendLine($"  Vulnerability DB:    {TerminalText.Sanitize(md.DbUpdatedAt ?? "unknown (not reported or not yet downloaded)")}");
            if (!string.IsNullOrEmpty(md.JavaDbUpdatedAt))
            {
                sb.AppendLine($"  Java DB:             {TerminalText.Sanitize(md.JavaDbUpdatedAt)}");
            }

            if (!string.IsNullOrEmpty(md.CheckBundleDigest))
            {
                sb.AppendLine($"  Check bundle:        {TerminalText.Sanitize(md.CheckBundleDigest)}");
            }
        }

        if (!p.Ok)
        {
            sb.AppendLine($"  Problem:             [{TerminalText.Sanitize(p.ProblemCode ?? "TRIVY_PROBE_FAILED")}] {TerminalText.Sanitize(p.ProblemMessage)}");
            sb.AppendLine("  Next step:           Install Trivy >= 0.58.0 on PATH or pass --trivy-path <absolute-path>.");
        }

        sb.AppendLine($"  Not checked:         {UnknownsNote}");
        return sb.ToString();
    }

    private static string FormatJson(TrivyProbeResult p)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("engine", ManagedEngines.Trivy);
            w.WriteString("status", p.Ok ? "ok" : "error");
            w.WriteString("minimumVersion", TrivyProbe.MinimumSupportedVersion);
            if (!string.IsNullOrEmpty(p.ExecutablePath)) w.WriteString("executablePath", p.ExecutablePath);
            if (!string.IsNullOrEmpty(p.Version)) w.WriteString("version", p.Version);
            if (p.Metadata is { } md)
            {
                w.WriteStartObject("metadata");
                if (md.DbUpdatedAt is not null) w.WriteString("dbUpdatedAt", md.DbUpdatedAt);
                if (md.JavaDbUpdatedAt is not null) w.WriteString("javaDbUpdatedAt", md.JavaDbUpdatedAt);
                if (md.CheckBundleDigest is not null) w.WriteString("checkBundleDigest", md.CheckBundleDigest);
                w.WriteEndObject();
            }

            if (!p.Ok)
            {
                w.WriteString("problemCode", p.ProblemCode ?? "TRIVY_PROBE_FAILED");
                w.WriteString("problemMessage", p.ProblemMessage ?? "trivy probe failed");
            }

            w.WriteStartArray("unknowns");
            w.WriteStringValue("registryAccess");
            w.WriteStringValue("networkReachability");
            w.WriteStringValue("targetDbFreshness");
            w.WriteEndArray();
            w.WriteString("note", UnknownsNote);
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} doctor --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
