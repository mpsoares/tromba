using Tromba.Cli.Tui;
using Tromba.Config;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Preview_reloads_policy_and_respects_explicit_flags(bool explicitDeny)
    {
        var dir = LicenseCurationTests.Fixture();
        var path = Path.Combine(dir, ".tromba.yaml");
        string[] flags = explicitDeny ? ["--deny-license", "ISC"] : [];
        var app = await Scanned([dir, "--source", Src, "--enrich", "none", "--licenses", .. flags]);
        Type(app, "3/other");
        app.HandleKey(K(ConsoleKey.Enter));
        Type(app, "oMIT");
        app.HandleKey(K(ConsoleKey.Tab));
        Type(app, "reviewed");
        File.WriteAllText(path, File.ReadAllText(path).Replace("proprietary, unknown", "proprietary", StringComparison.Ordinal)
            + "\n  deny_licenses: [MIT]\n");
        app.HandleKey(K(ConsoleKey.Enter));
        var preview = string.Join("\n", app.Render(150, 40));
        Assert.Contains("no violation ->", preview, StringComparison.Ordinal);
        Assert.Contains(explicitDeny ? "-> compliant" : "MIT is listed in deny_licenses", preview, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(!explicitDeny, app.Outcome!.Report.Licenses!.PolicyViolations!.Any(v => v.Package == "other"));
    }

    [Fact]
    public async Task Curating_previews_exact_version_before_saving_and_rescans()
    {
        var dir = LicenseCurationTests.Fixture();
        var path = Path.Combine(dir, ".tromba.yaml");
        var original = File.ReadAllText(path);
        var app = await Scanned(dir, "--source", Src, "--enrich", "none", "--licenses");
        app.HandleKey(C('3'));
        Type(app, "/other");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Single(app.VisibleLicenses());
        app.HandleKey(C('o'));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        Type(app, "MIT");
        app.HandleKey(K(ConsoleKey.Tab));
        Type(app, "verified: #42");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("violation -> compliant", string.Join("\n", app.Render(150, 40)), StringComparison.Ordinal);
        Assert.Equal(original, File.ReadAllText(path));
        app.HandleKey(K(ConsoleKey.Escape));
        app.HandleKey(K(ConsoleKey.Enter));
        File.AppendAllText(path, "\n# concurrent edit\n");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("changed", string.Join("\n", app.Render(150, 40)), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        var rule = Assert.Single(RepoConfig.LoadFile(path).Licenses.Overrides, r => r.Catalog is null);
        Assert.Equal("1.0.0", rule.Version);
        Assert.Equal("npm:other", rule.Package);
        Assert.Equal("verified: #42", rule.Reason);
        Assert.Contains("# keep me", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Contains("# concurrent edit", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Equal("MIT", app.Outcome!.Report.Licenses!.Packages.Single(p => p.Name == "other").License);
    }
}
