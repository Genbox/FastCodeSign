using System.IO.Compression;

namespace Genbox.FastCodeSign.Tests.Code;

internal static class BundleExtractor
{
    /// <summary>
    /// Extracts a zipped bundle and gives the owner read and write access to every file. On Unix, .NET applies the
    /// mode stored in an entry's external attributes even when the zip was made on Windows, and MyApp.dat stores 0010
    /// for Contents/Resources/ProblemReporter.icns, which leaves it unreadable.
    /// </summary>
    public static void Extract(string zipPath, string destination)
    {
        ZipFile.ExtractToDirectory(zipPath, destination, true);

        if (OperatingSystem.IsWindows())
            return;

        foreach (string file in Directory.EnumerateFiles(destination, "*", SearchOption.AllDirectories))
            File.SetUnixFileMode(file, File.GetUnixFileMode(file) | UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
