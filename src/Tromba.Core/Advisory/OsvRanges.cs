using Tromba.Versioning;

namespace Tromba.Advisory;

public static class OsvRanges
{
    /// <summary>
    /// Sequential OSV event evaluation: introduced opens a span ("0" = from the beginning), fixed closes it exclusively,
    /// last_affected closes it inclusively. Versions that do not parse never match.
    /// </summary>
    public static bool Contains(RawRange range, string version)
    {
        var pv = SemVer.Parse(version);
        if (!pv.Valid)
        {
            return false;
        }

        var inRange = false;
        foreach (var ev in range.Events)
        {
            var intro = ev.Introduced?.Trim();
            if (!string.IsNullOrEmpty(intro))
            {
                if (intro == "0")
                {
                    inRange = true;
                }
                else if (SemVer.Parse(intro) is { Valid: true } pi && SemVer.Compare(pv, pi) >= 0)
                {
                    inRange = true;
                }
            }

            var fixedV = ev.Fixed?.Trim();
            if (!string.IsNullOrEmpty(fixedV) && SemVer.Parse(fixedV) is { Valid: true } pf && SemVer.Compare(pv, pf) >= 0)
            {
                inRange = false;
            }

            var last = ev.LastAffected?.Trim();
            if (!string.IsNullOrEmpty(last) && SemVer.Parse(last) is { Valid: true } pl && SemVer.Compare(pv, pl) > 0)
            {
                inRange = false;
            }
        }

        return inRange;
    }
}
