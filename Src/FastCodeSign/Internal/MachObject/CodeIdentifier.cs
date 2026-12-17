namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class CodeIdentifier
{
    /// <summary>
    /// The identifier codesign gives code from its file name, as Apple's DiskRep::canonicalIdentifier does: the last extension is removed unless it is numeric, and
    /// of the numeric suffixes only the first is kept ("libz.1.2.3.dylib" becomes "libz.1", "foo2.3" becomes "foo2", "libz.so.1" stays as it is). A name that
    /// starts with a digit or a dot keeps its numeric suffixes. When that leaves nothing (".hidden"), the file name is used, since an identifier cannot be empty.
    /// </summary>
    internal static string FromFileName(string fileName)
    {
        string s = Path.GetFileName(fileName);

        int p = s.LastIndexOf('.');
        if (p >= 0 && p + 1 < s.Length && !char.IsAsciiDigit(s[p + 1]))
            s = s[..p];

        if (s.Length == 0)
            return Path.GetFileName(fileName);

        if (IsDigitOrDot(s[0]))
            return s;

        p = s.Length - 1;
        while (IsDigitOrDot(s[p]))
            p--;

        p++;
        if (p < s.Length && s[p] == '.')
            p++;

        while (p < s.Length && char.IsAsciiDigit(s[p]))
            p++;

        return s[..p];

        static bool IsDigitOrDot(char c) => char.IsAsciiDigit(c) || c == '.';
    }
}
