using Tromba.Engine;

namespace Tromba.Tests.Unit;

public sealed class LicenseTests
{
    [Theory]
    [InlineData("MIT", "permissive")]
    [InlineData("mit", "permissive")]
    [InlineData("Apache-2.0", "permissive")]
    [InlineData("LGPL-2.1-or-later", "weak-copyleft")]
    [InlineData("GPL-3.0-only", "strong-copyleft")]
    [InlineData("AGPL-3.0", "strong-copyleft")]
    [InlineData("GPL-2.0 OR MIT", "permissive")]
    [InlineData("MIT AND GPL-3.0", "strong-copyleft")]
    [InlineData("MIT AND Foo-Unknown", "unknown")]
    [InlineData("GPL-3.0 AND Foo-Unknown", "strong-copyleft")]
    [InlineData("(MIT OR GPL-3.0) AND LGPL-2.1", "weak-copyleft")]
    [InlineData("((GPL-2.0))", "strong-copyleft")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "strong-copyleft")]
    [InlineData("Apache-2.0 WITH LLVM-exception", "permissive")]
    [InlineData("", "unknown")]
    [InlineData("UNLICENSED", "unknown")]
    [InlineData("SEE LICENSE IN LICENSE.txt", "unknown")]
    [InlineData("LicenseRef-Proprietary", "unknown")]
    public void Classifies_spdx_expressions(string expr, string tier) => Assert.Equal(tier, LicenseTiers.Classify(expr));

    [Fact]
    public void Overrides_win_over_builtin_table()
    {
        var o = new Dictionary<string, string>(StringComparer.Ordinal) { ["LICENSEREF-CORP"] = "permissive", ["MPL-2.0"] = "strong-copyleft" };
        Assert.Equal("permissive", LicenseTiers.Classify("LicenseRef-Corp", o));
        Assert.Equal("strong-copyleft", LicenseTiers.Classify("MPL-2.0", o));
    }

    [Theory]
    [InlineData("https://licenses.nuget.org/MIT", "MIT")]
    [InlineData("https://licenses.nuget.org/Apache-2.0%20OR%20MIT", "Apache-2.0 OR MIT")]
    [InlineData("http://opensource.org/licenses/MIT", "MIT")]
    [InlineData("https://www.apache.org/licenses/LICENSE-2.0.html", "Apache-2.0")]
    [InlineData("https://www.gnu.org/licenses/lgpl-3.0.html", "LGPL-3.0-only")]
    [InlineData("https://github.com/acme/lib/blob/main/LICENSE", null)]
    [InlineData("", null)]
    public void Maps_well_known_license_urls(string url, string? expected) => Assert.Equal(expected, LicenseTiers.MapLicenseUrl(url));

    [Fact]
    public void Nuspec_reader_is_xxe_safe_and_handles_file_licenses()
    {
        var dir = TestSupport.NewTempDir();
        var xxe = Path.Combine(dir, "xxe.nuspec");
        File.WriteAllText(xxe, "<?xml version=\"1.0\"?><!DOCTYPE p [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><package><metadata><license type=\"expression\">&x;</license></metadata></package>");
        var file = Path.Combine(dir, "file.nuspec");
        File.WriteAllText(file, "<package><metadata><license type=\"file\">LICENSE.md</license></metadata></package>");

        Assert.Null(LicenseTiers.ReadNuspecLicense([xxe]));
        Assert.Equal("SEE LICENSE IN LICENSE.md", LicenseTiers.ReadNuspecLicense([Path.Combine(dir, "missing.nuspec"), file]));
        Assert.Equal("unknown", LicenseTiers.Classify(LicenseTiers.ReadNuspecLicense([file])));
    }

    [Fact]
    public void ParseList_validates_and_dedupes()
    {
        Assert.Equal(["unknown", "permissive"], LicenseTiers.ParseList(" Unknown,permissive,unknown,", "x", m => new ArgumentException(m)));
        Assert.Throws<ArgumentException>(() => LicenseTiers.ParseList("gpl", "x", m => new ArgumentException(m)));
        Assert.Throws<ArgumentException>(() => LicenseTiers.ParseList(" , ", "x", m => new ArgumentException(m)));
    }
}
