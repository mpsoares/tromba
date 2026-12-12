using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Tromba.Cli;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>markdown, action-md, html, sarif, csv, cyclonedx-json and split work-item reports (offline: local: source, mocked intel).</summary>
public sealed class RendererTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static readonly string[] Formats = ["markdown", "action-md", "html", "sarif", "csv", "cyclonedx-json"];

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    /// <summary>Advisory copy whose lodash record carries markup, a formula payload and a javascript: reference.</summary>
    private static string HostileAdvisories()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Advisories);
        var path = Path.Combine(dir, "npm", "lodash.json");
        var node = JsonNode.Parse(File.ReadAllText(path))!;
        node["summary"] = "=HYPERLINK(\"x\") <script>alert(1)</script> | *bold* `tick`";
        node["references"] = new JsonArray(new JsonObject { ["type"] = "ADVISORY", ["url"] = "javascript:alert(1)" });
        File.WriteAllText(path, node.ToJsonString());
        return dir;
    }

    private static MockHttpHandler Intel() => new(r => r.Uri.Host switch
    {
        "www.cisa.gov" => MockHttpHandler.Json(EnricherTests.KevFeed),
        "api.first.org" => MockHttpHandler.Json(EnricherTests.Epss(HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',').Select(c => (c, (object)"0.5", (object)"0.9")).ToArray())),
        _ => throw new InvalidOperationException("unexpected host " + r.Uri.Host),
    });

    private static async Task<TestSupport.CliResult> Run(MockHttpHandler? h, params string[] args)
    {
        var deps = h is null ? TestSupport.Deps : new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static Task<TestSupport.CliResult> Offline(string repo, string format, params string[] extra) =>
        Run(null, ["scan", repo, "--source", Src, "--enrich", "none", "--format", format, .. extra]);

    private static async Task<ScanOutcome> Scan(string repo, string src, params string[] extra)
    {
        var p = ArgParser.Parse(["scan", repo, "--source", src, "--enrich", "none", .. extra]);
        return await ScanPipeline.ExecuteAsync(p.Options, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Every_format_is_deterministic_and_output_file_matches_stdout()
    {
        var repo = CleanRepo();
        var outDir = TestSupport.NewTempDir();
        foreach (var f in Formats)
        {
            var a = await Offline(repo, f);
            var b = await Offline(repo, f);
            Assert.Equal(1, a.ExitCode); // high findings fail the default policy
            Assert.DoesNotContain("error:", a.Stderr, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(a.Stdout), f);
            Assert.Equal(a.Stdout, b.Stdout);

            var file = Path.Combine(outDir, "r." + f);
            var c = await Offline(repo, f, "--output", file);
            Assert.Equal("", c.Stdout);
            var bytes = File.ReadAllBytes(file);
            Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, f + " must not have a BOM");
            Assert.Equal(a.Stdout, Encoding.UTF8.GetString(bytes));
        }
    }

    [Theory]
    [InlineData("md", "markdown")]
    [InlineData("cyclonedx", "cyclonedx-json")]
    [InlineData("SARIF", "sarif")]
    public void Format_aliases_normalize(string given, string expected)
    {
        Assert.Equal(expected, ArgParser.Parse(["scan", "--format", given]).Options.Format);
    }

    [Fact]
    public async Task Sarif_is_valid_2_1_0_with_indexed_rules_levels_and_hashed_artifacts()
    {
        var r = await Offline(CleanRepo(), "sarif");
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("2.1.0", root.GetProperty("version").GetString());
        var run = root.GetProperty("runs")[0];
        var rules = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Select(x => x.GetProperty("id").GetString()!).ToList();
        Assert.Equal(rules.Order(StringComparer.Ordinal), rules);
        Assert.Equal(rules.Count, rules.Distinct(StringComparer.Ordinal).Count());

        var results = run.GetProperty("results").EnumerateArray().ToList();
        Assert.Equal(8, results.Count);
        foreach (var res in results)
        {
            Assert.Equal(res.GetProperty("ruleId").GetString(), rules[res.GetProperty("ruleIndex").GetInt32()]);
            Assert.NotEmpty(res.GetProperty("locations").EnumerateArray());
            Assert.StartsWith(res.GetProperty("ruleId").GetString()! + "|", res.GetProperty("partialFingerprints").GetProperty("trombaFinding/v1").GetString(), StringComparison.Ordinal);
        }

        string Level(string id) => results.First(x => x.GetProperty("ruleId").GetString() == id).GetProperty("level").GetString()!;
        Assert.Equal("error", Level("GHSA-ghhp-997w-qr28"));
        Assert.Equal("error", Level("GHSA-5crp-9r3c-p9vr"));
        Assert.Equal("warning", Level("GHSA-sqlc-0000-0000"));
        Assert.Equal("note", Level("GHSA-fa00-0000-0000"));
        Assert.Equal("note", Level("GHSA-legacy-0000-0000"));

        var rule = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Single(x => x.GetProperty("id").GetString() == "GHSA-ghhp-997w-qr28");
        Assert.Equal("9.8", rule.GetProperty("properties").GetProperty("security-severity").GetString());

        var artifacts = run.GetProperty("artifacts").EnumerateArray().ToList();
        Assert.Equal(5, artifacts.Count);
        Assert.All(artifacts, a => Assert.Matches("^[0-9a-f]{64}$", a.GetProperty("hashes").GetProperty("sha-256").GetString()));
    }

    [Fact]
    public async Task Csv_has_stable_columns_crlf_quoting_and_formula_guard()
    {
        var clean = await Offline(CleanRepo(), "csv");
        var lines = clean.Stdout.Split("\r\n");
        Assert.Equal("", lines[^1]); // CRLF-terminated
        Assert.StartsWith("severity,cvss_score,ecosystem,package,version,", lines[0], StringComparison.Ordinal);
        Assert.Equal(1 + 8, lines.Length - 1);
        Assert.DoesNotContain('\n', clean.Stdout.Replace("\r\n", "", StringComparison.Ordinal));
        Assert.Contains(",npm,@babel/traverse,7.22.0,", clean.Stdout, StringComparison.Ordinal); // scoped npm names are not mangled

        var hostile = await Run(null, "scan", CleanRepo(), "--source", "local:" + HostileAdvisories(), "--enrich", "none", "--format", "csv");
        var row = hostile.Stdout.Split("\r\n").Single(l => l.Contains(",lodash,", StringComparison.Ordinal));
        Assert.EndsWith(",\"'=HYPERLINK(\"\"x\"\") <script>alert(1)</script> | *bold* `tick`\"", row, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("=1+1", "'=1+1")]
    [InlineData("-5", "-5")]
    [InlineData("+cmd", "'+cmd")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("@scope/pkg", "@scope/pkg")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("\tx", "'\tx")]
    public void Csv_field_encoding(string input, string expected) => Assert.Equal(expected, CsvRenderer.Field(input));

    [Theory]
    [InlineData("npm", "@babel/traverse", "7.22.0", "pkg:npm/%40babel/traverse@7.22.0")]
    [InlineData("npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")]
    [InlineData("NuGet", "Newtonsoft.Json", "13.0.1", "pkg:nuget/Newtonsoft.Json@13.0.1")]
    [InlineData("NuGet", "Pkg", "1.0.0-beta+build", "pkg:nuget/Pkg@1.0.0-beta%2Bbuild")]
    public void Purls_follow_package_url_spec(string eco, string name, string version, string expected) =>
        Assert.Equal(expected, CycloneDxRenderer.Purl(eco, name, version));

    [Fact]
    public async Task CycloneDx_lists_sorted_unique_components_with_resolvable_edges()
    {
        var r = await Offline(CleanRepo(), "cyclonedx");
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("CycloneDX", root.GetProperty("bomFormat").GetString());
        Assert.Equal("1.5", root.GetProperty("specVersion").GetString());
        var purls = root.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("purl").GetString()!).ToList();
        Assert.Equal(purls.Order(StringComparer.Ordinal), purls);
        Assert.Equal(purls.Count, purls.Distinct(StringComparer.Ordinal).Count());
        Assert.Contains("pkg:npm/%40babel/traverse@7.22.0", purls);
        Assert.Contains("pkg:nuget/System.Text.Encodings.Web@4.5.0", purls);

        var refs = root.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!).Append("root").ToHashSet(StringComparer.Ordinal);
        var deps = root.GetProperty("dependencies").EnumerateArray().ToList();
        Assert.Contains(deps, d => d.GetProperty("ref").GetString() == "root");
        foreach (var d in deps)
        {
            Assert.Contains(d.GetProperty("ref").GetString()!, refs);
            if (d.TryGetProperty("dependsOn", out var on))
            {
                Assert.All(on.EnumerateArray(), x => Assert.Contains(x.GetString()!, refs));
            }
        }

        var dev = root.GetProperty("components").EnumerateArray().Single(c => c.GetProperty("purl").GetString() == "pkg:npm/%40babel/traverse@7.22.0");
        Assert.Contains(dev.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:dev" && p.GetProperty("value").GetString() == "true");
    }

    [Fact]
    public async Task Human_formats_escape_untrusted_text_and_drop_unsafe_urls()
    {
        var repo = CleanRepo();
        var src = "local:" + HostileAdvisories();
        foreach (var f in new[] { "markdown", "action-md", "html" })
        {
            var r = await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", f);
            Assert.Equal(1, r.ExitCode);
            Assert.DoesNotContain("javascript:", r.Stdout, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotMatch(@"(?i)(?<!\\)<script", r.Stdout); // markdown shows it escaped (\<script\>)
        }

        var html = (await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", "html")).Stdout;
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);

        var md = (await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", "markdown")).Stdout;
        Assert.Contains("\\<script\\>", md, StringComparison.Ordinal);
        Assert.Contains("\\| \\*bold\\*", md, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Action_md_buckets_and_priorities_follow_kev_and_severity()
    {
        var r = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--enrich", "kev", "--format", "action-md");
        var md = r.Stdout;
        Assert.Contains("## 1. Quick Wins", md, StringComparison.Ordinal);
        Assert.Contains("## 2. Planned Upgrades", md, StringComparison.Ordinal);
        Assert.Contains("## 3. Transitive Dependencies & Unfixable Advisories", md, StringComparison.Ordinal);
        Assert.Contains("[P0 · HIGH 7.2 · CISA KEV] `lodash`", md, StringComparison.Ordinal); // KEV lifts a high to P0
        Assert.Contains("[P1 · HIGH 7.5] `Newtonsoft.Json`", md, StringComparison.Ordinal);
        Assert.Contains("[P2 · MEDIUM 5.3] `Microsoft.Data.SqlClient`", md, StringComparison.Ordinal);
        Assert.Contains("dotnet add \"src/Api/Api.csproj\" package Newtonsoft.Json --version 13.0.1", md, StringComparison.Ordinal);
        Assert.Contains("Definition of Done", md, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Services/Billing/Billing.Api/Billing.Api.csproj", "Services/Billing")]
    [InlineData("NugetPackages/Platform/Core/Core.csproj", "NugetPackages/Platform")]
    [InlineData("Connectors/Plugins/Foo/Foo.csproj", "Connectors")]
    [InlineData("src/Api.csproj", "src")]
    [InlineData("./src\\Api\\Api.csproj", "src/Api")]
    [InlineData("App.csproj", "root")]
    public void Service_group_derivation(string path, string expected) => Assert.Equal(expected, SplitReports.DeriveServiceGroup(path));

    [Theory]
    [InlineData("Services/Billing", "services-billing")]
    [InlineData("npm/@babel/traverse@7.22.0", "npm-babel-traverse-7.22.0")]
    [InlineData("  ..//  ", "item")]
    [InlineData("A b\\C", "a-b-c")]
    public void File_slugs_are_safe(string key, string expected) => Assert.Equal(expected, SplitReports.SafeFileSlug(key));

    [Fact]
    public void File_slugs_are_capped_at_90_chars() => Assert.Equal(90, SplitReports.SafeFileSlug(new string('a', 200)).Length);

    [Fact]
    public async Task Split_by_service_writes_scoped_work_items_and_priority_ordered_index()
    {
        var repo = CleanRepo();
        var outDir = Path.Combine(TestSupport.NewTempDir(), "nested", "out");
        var r = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir);
        Assert.Equal(1, r.ExitCode);
        Assert.Equal($"Generated 5 action-md work-item report(s) in {outDir} (index: {Path.Combine(outDir, "index.md")})\n", r.Stdout);
        Assert.Equal(["index.md", "src-api.md", "src-shared.md", "src-worker.md", "tests.md", "web.md"], Directory.GetFiles(outDir).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        var index = File.ReadAllText(Path.Combine(outDir, "index.md"));
        var rows = index.Split('\n').Where(l => l.StartsWith("| **P", StringComparison.Ordinal)).ToList();
        Assert.Equal(5, rows.Count);
        Assert.StartsWith("| **P0** | `src/Api` |", rows[0], StringComparison.Ordinal);
        Assert.StartsWith("| **P2** | `src/Shared` |", rows[^1], StringComparison.Ordinal);
        Assert.Contains("[tests.md](tests.md)", index, StringComparison.Ordinal);

        Assert.Contains("- **Scope:** `src/Shared`", File.ReadAllText(Path.Combine(outDir, "src-shared.md")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Split_json_scopes_locations_metrics_and_test_only_per_service()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var tests = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "tests.json"))).RootElement;
        Assert.Equal("tests", tests.GetProperty("metadata").GetProperty("targetPath").GetString());
        var findings = tests.GetProperty("findings").EnumerateArray().ToList();
        Assert.Equal(findings.Count, tests.GetProperty("metrics").GetProperty("displayedFindings").GetInt32());
        Assert.All(findings, f =>
        {
            Assert.True(f.GetProperty("testOnly").GetBoolean());
            Assert.All(f.GetProperty("locations").EnumerateArray(), l => Assert.StartsWith("tests/", l.GetProperty("projectPath").GetString(), StringComparison.Ordinal));
        });

        // Newtonsoft.Json is used by src/Api and tests: the src/Api copy is not test-only.
        var api = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "src-api.json"))).RootElement;
        var nj = api.GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("package").GetProperty("name").GetString() == "Newtonsoft.Json");
        Assert.False(nj.TryGetProperty("testOnly", out _));
        Assert.All(nj.GetProperty("locations").EnumerateArray(), l => Assert.StartsWith("src/Api/", l.GetProperty("projectPath").GetString(), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Split_by_package_html_writes_one_file_per_version_and_html_index()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "package", "--output-dir", outDir, "--format", "html");
        Assert.Equal(1, r.ExitCode);
        var files = Directory.GetFiles(outDir).Select(Path.GetFileName).ToList();
        Assert.Equal(9, files.Count);
        Assert.Contains("index.html", files);
        Assert.Contains("npm-babel-traverse-7.22.0.html", files);
        Assert.Contains("nuget-newtonsoft.json-12.0.1.html", files);
        var index = File.ReadAllText(Path.Combine(outDir, "index.html"));
        Assert.Contains("href=\"nuget-newtonsoft.json-12.0.1.html\"", index, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", index, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Split_never_overwrites_the_index_and_disambiguates_colliding_slugs()
    {
        var outcome = await Scan(CleanRepo(), Src);
        var report = outcome.Report;
        // Force service keys "index", "Index" and "index-2" (case-insensitive collisions on Windows/macOS).
        var paths = new[] { "index/A/A.csproj", "Index/B/B.csproj", "index-2/C.csproj" };
        for (var i = 0; i < report.Findings.Count; i++)
        {
            foreach (var l in report.Findings[i].Locations)
            {
                l.ProjectPath = paths[i % paths.Length];
            }
        }

        var outDir = TestSupport.NewTempDir();
        var summary = SplitReports.Write(report, SplitReports.ByService, ReportFormats.ActionMarkdown, outDir, new RenderSettings());
        var names = summary.Entries.Select(e => e.FileName).ToList();
        Assert.Equal(3, names.Count);
        Assert.Equal(3, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.DoesNotContain("index.md", names, StringComparer.OrdinalIgnoreCase);
        Assert.StartsWith("# tromba Remediation Work-Item Index", File.ReadAllText(Path.Combine(outDir, "index.md")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Split_with_no_findings_writes_only_an_index()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir, "--min-severity", "critical", "--severity", "low", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        Assert.StartsWith("Generated 0 action-md", r.Stdout, StringComparison.Ordinal);
        Assert.Equal(["index.md"], Directory.GetFiles(outDir).Select(Path.GetFileName));
        Assert.Contains("zero work items generated", File.ReadAllText(Path.Combine(outDir, "index.md")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--split-by", "service")]
    [InlineData("--output-dir", "OUT")]
    [InlineData("--split-by", "service", "--output-dir", "OUT", "--output", "r.md")]
    [InlineData("--split-by", "service", "--output-dir", "OUT", "--format", "cyclonedx")]
    [InlineData("--split-by", "team", "--output-dir", "OUT")]
    [InlineData("--output-dir", "")]
    public async Task Split_usage_errors_exit_two(params string[] extra)
    {
        var dir = TestSupport.NewTempDir();
        var args = extra.Select(a => a == "OUT" ? Path.Combine(dir, "out") : a).ToArray();
        var r = await Run(null, ["scan", CleanRepo(), "--source", Src, "--enrich", "none", .. args]);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.StartsWith("error:", r.Stderr, StringComparison.Ordinal);
        Assert.False(Directory.Exists(Path.Combine(dir, "out")));
    }

    [Fact]
    public async Task Output_dir_that_is_a_file_fails_fast()
    {
        var file = Path.Combine(TestSupport.NewTempDir(), "taken");
        File.WriteAllText(file, "keep");
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "package", "--output-dir", file);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("existing file", r.Stderr, StringComparison.Ordinal);
        Assert.Equal("keep", File.ReadAllText(file));
    }

    [Fact]
    public void Split_defaults_to_action_md_and_keeps_explicit_format()
    {
        Assert.Equal("action-md", ArgParser.Parse(["scan", "--split-by", "service", "--output-dir", "x"]).Options.Format);
        Assert.Equal("table", ArgParser.Parse(["scan", "--split-by", "service", "--output-dir", "x", "--format", "table"]).Options.Format);
        var eff = ArgParser.Parse(["scan", "--split-by", "package", "--output-dir", "x"]).Options.ToEffectiveOptions();
        Assert.Equal(("x", "package"), (eff.OutputDir, eff.SplitBy));
    }
}
