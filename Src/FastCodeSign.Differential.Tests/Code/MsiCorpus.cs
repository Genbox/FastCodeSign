namespace Genbox.FastCodeSign.Differential.Tests.Code;

// Real installer files, from the folder in FASTCODESIGN_MSI_CORPUS, or else the installers Windows caches for installed products
internal static class MsiCorpus
{
    internal const string EnvironmentVariable = "FASTCODESIGN_MSI_CORPUS";

    private static readonly Lazy<Dictionary<string, string>> Files = new Lazy<Dictionary<string, string>>(Find);

    internal static string Folder => Environment.GetEnvironmentVariable(EnvironmentVariable) is { Length: > 0 } folder
        ? folder
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Installer");

    internal static IEnumerable<string> Ids => Files.Value.Keys;
    internal static bool IsAvailable => Files.Value.Count > 0;

    internal static byte[] Read(string id) => File.ReadAllBytes(Files.Value[id]);

    private static Dictionary<string, string> Find()
    {
        if (!Directory.Exists(Folder))
            return [];

        try
        {
            // Ids are relative paths, so a corpus with subfolders gives each file a unique and stable name
            return Directory.EnumerateFiles(Folder, "*.msi", SearchOption.AllDirectories)
                            .Order(StringComparer.OrdinalIgnoreCase)
                            .ToDictionary(x => Path.GetRelativePath(Folder, x), x => x, StringComparer.OrdinalIgnoreCase);
        }
        catch (UnauthorizedAccessException)
        {
            return [];
        }
    }
}