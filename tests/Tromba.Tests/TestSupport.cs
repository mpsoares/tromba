using System.Text;
using Tromba.Cli;
using Tromba.Scanning;

namespace Tromba.Tests;

internal static class TestSupport
{
    public static readonly DateTimeOffset FixedNow = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    public static string FixturesDir => Path.Combine(AppContext.BaseDirectory, "Fixtures");

    public static string Mixed => Path.Combine(FixturesDir, "mixed");

    public static string Advisories => Path.Combine(FixturesDir, "advisories");

    public static string SchemaPath => Path.Combine(AppContext.BaseDirectory, "schemas", "report.v1.schema.json");

    /// <summary>Default deps: fixed clock and a transport that fails every request, so no test can reach the network.</summary>
    public static ScanDependencies Deps => new() { Clock = () => FixedNow, HttpHandler = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network access attempted in test"))), Delay = (_, _) => Task.CompletedTask };

    public sealed record CliResult(int ExitCode, string Stdout, string Stderr);

    public static async Task<CliResult> RunCli(params string[] args)
    {
        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, Deps, TestContext.Current.CancellationToken);
        return new CliResult(code, stdout.ToString(), stderr.ToString());
    }

    /// <summary>Copies a fixture subtree to a fresh temp directory (for tests that mutate or need isolation).</summary>
    public static string CopyToTemp(string source)
    {
        var dest = Path.Combine(Path.GetTempPath(), "tromba-tests", Guid.NewGuid().ToString("N"));
        foreach (var dir in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
        {
            Directory.CreateDirectory(dir.Replace(source, dest, StringComparison.Ordinal));
        }

        Directory.CreateDirectory(dest);
        foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            File.Copy(file, file.Replace(source, dest, StringComparison.Ordinal));
        }

        return dest;
    }

    public static string NewTempDir()
    {
        var d = Path.Combine(Path.GetTempPath(), "tromba-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }
}
