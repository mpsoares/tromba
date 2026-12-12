using System.Text;
using System.Text.RegularExpressions;

namespace Tromba.Render;

/// <summary>Neutralizes untrusted advisory/path text for terminal output.</summary>
public static partial class TerminalText
{
    // CSI (ESC [ ... final), OSC (ESC ] ... BEL | ESC \), other two-byte ESC sequences, and 8-bit CSI/OSC introducers.
    [GeneratedRegex(@"\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(\x07|\x1B\\)?|\x1B[@-Z\\-_]|[\u009B\u009D][^\u0007]*", RegexOptions.CultureInvariant)]
    private static partial Regex EscapeSequences();

    public static string Sanitize(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "";
        }

        var stripped = EscapeSequences().Replace(s, "");
        var sb = new StringBuilder(stripped.Length);
        foreach (var c in stripped)
        {
            if (c is '\n' or '\r' or '\t')
            {
                sb.Append(' ');
            }
            else if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }

        return sb.ToString().Trim();
    }

    public static string Truncate(string s, int width)
    {
        if (width <= 0 || s.Length <= width) return s;
        return width <= 1 ? s[..width] : s[..(width - 1)] + "…";
    }
}
