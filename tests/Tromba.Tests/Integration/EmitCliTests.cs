using System.Text.Json;

namespace Tromba.Tests.Integration;

/// <summary><c>--emit format=file</c>: several reports from one scan, byte-identical to the single-format runs.</summary>
public sealed class EmitCliTests
{
    private static readonly string Src = "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    [Fact]
    public async Task Emits_match_single_format_runs_and_keep_the_exit_code()
    {
        var repo = CleanRepo();
        var outDir = TestSupport.NewTempDir();
        var json = Path.Combine(outDir, "r.json");
        var sarif = Path.Combine(outDir, "r.sarif");
        var md = Path.Combine(outDir, "r.md");
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--output", json, "--emit", "sarif=" + sarif, "--emit=md=" + md);
        Assert.Equal(1, r.ExitCode); // policy fail with default --fail-on high, as without --emit
        Assert.Equal("", r.Stdout);

        var soloSarif = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "sarif");
        var soloMd = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "markdown");
        Assert.Equal(soloSarif.Stdout, await File.ReadAllTextAsync(sarif, TestContext.Current.CancellationToken));
        Assert.Equal(soloMd.Stdout, await File.ReadAllTextAsync(md, TestContext.Current.CancellationToken));
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(json, TestContext.Current.CancellationToken));
        Assert.Equal("fail", doc.RootElement.GetProperty("policyStatus").GetString());
    }

    [Fact]
    public async Task Primary_report_still_goes_to_stdout_when_only_emits_are_files()
    {
        var repo = CleanRepo();
        var sarif = Path.Combine(TestSupport.NewTempDir(), "r.sarif");
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--emit", "sarif=" + sarif);
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        Assert.True(File.Exists(sarif));
    }

    [Theory]
    [InlineData("sarif")]
    [InlineData("=x.sarif")]
    [InlineData("sarif=")]
    [InlineData("bogus=x.txt")]
    public async Task Malformed_emit_is_a_usage_error(string value)
    {
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--emit", value);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--emit", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Duplicate_paths_and_split_by_are_rejected_before_scanning()
    {
        var dir = TestSupport.NewTempDir();
        var p = Path.Combine(dir, "same.txt");
        var dup = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--output", p, "--emit", "sarif=" + p);
        Assert.Equal(2, dup.ExitCode);
        Assert.Contains("more than once", dup.Stderr, StringComparison.Ordinal);

        var split = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--split-by", "service", "--output-dir", dir, "--emit", "sarif=" + p);
        Assert.Equal(2, split.ExitCode);
        Assert.Contains("--split-by", split.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unwritable_emit_path_fails_fast_without_writing_anything()
    {
        var dir = TestSupport.NewTempDir();
        var json = Path.Combine(dir, "r.json");
        var bad = Path.Combine(dir, "missing", "r.sarif");
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json", "--output", json, "--emit", "sarif=" + bad);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--emit", r.Stderr, StringComparison.Ordinal);
        Assert.False(File.Exists(json));
    }
}
