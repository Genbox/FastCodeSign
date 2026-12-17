namespace Genbox.FastCodeSign.Differential.Tests.Code;

// Real files of one format. By default these are the few in Files/Corpus, picked so each brings a signature trait of its own (hash, signer, timestamp kind and
// authority, nesting). An environment variable points it at other folders (separated by ';'), such as C:\Windows\Installer for installers, or
// C:\Windows\SoftwareDistribution and C:\Windows\servicing for cabinets. FASTCODESIGN_CORPUS_SAMPLE then tests only that many of their files, and
// FASTCODESIGN_CORPUS_MAX_MB leaves out larger ones.
internal sealed class Corpus(string extension, string name, string environmentVariable)
{
    private const string SampleVariable = "FASTCODESIGN_CORPUS_SAMPLE";
    private const string MaxSizeVariable = "FASTCODESIGN_CORPUS_MAX_MB";

    private readonly Lazy<Dictionary<string, string>> _files = new Lazy<Dictionary<string, string>>(() => Find(extension, name, environmentVariable));

    internal static Corpus Msi { get; } = new Corpus(".msi", "Msi", "FASTCODESIGN_MSI_CORPUS");
    internal static Corpus Cab { get; } = new Corpus(".cab", "Cab", "FASTCODESIGN_CAB_CORPUS");

    internal string Extension => extension;
    internal IEnumerable<string> Ids => _files.Value.Keys;
    internal bool IsAvailable => _files.Value.Count > 0;

    internal byte[] Read(string id) => File.ReadAllBytes(_files.Value[id]);

    private static Dictionary<string, string> Find(string extension, string name, string environmentVariable)
    {
        // The repository keeps its test files as .dat
        string[] folders = [Path.Combine(Workspace.FilesDir, "Corpus", name)];
        string pattern = "*.dat";

        if (Environment.GetEnvironmentVariable(environmentVariable) is { Length: > 0 } text)
        {
            folders = text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            pattern = "*" + extension;
        }

        long maxSize = long.MaxValue;
        if (Environment.GetEnvironmentVariable(MaxSizeVariable) is { } maxText && long.TryParse(maxText, out long mb))
            maxSize = checked(mb * 1024 * 1024);

        EnumerationOptions options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        List<(string Id, string Path, long Length)> files = [];
        HashSet<string> ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        HashSet<(string, long)> seen = [];

        foreach (string folder in folders.Where(Directory.Exists))
        {
            foreach (FileInfo file in new DirectoryInfo(folder).EnumerateFiles(pattern, options).OrderBy(static x => x.FullName, StringComparer.OrdinalIgnoreCase))
            {
                // Windows Update keeps the same package in several download folders, so a name and size seen before is left out
                if (file.Length > maxSize || !seen.Add((file.Name.ToUpperInvariant(), file.Length)))
                    continue;

                // Ids are relative paths, with the folder's name in front when there are several folders, so each file gets a unique and stable name
                string id = Path.GetRelativePath(folder, file.FullName).Replace('\\', '/');
                if (folders.Length > 1)
                    id = Path.GetFileName(Path.TrimEndingDirectorySeparator(folder)) + "/" + id;

                if (ids.Add(id))
                    files.Add((id, file.FullName, file.Length));
            }
        }

        if (Environment.GetEnvironmentVariable(SampleVariable) is { } sampleText && int.TryParse(sampleText, out int count) && count > 0 && files.Count > count)
            files = Sample(files, count);

        return files.OrderBy(static x => x.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(static x => x.Id, static x => x.Path, StringComparer.OrdinalIgnoreCase);
    }

    // One folder often holds many files of one package and maker, so the sample takes the median-sized file of each folder, and spreads its picks among those
    // evenly from the smallest to the largest. With fewer folders than picks, the rest are spread over the other files.
    private static List<(string Id, string Path, long Length)> Sample(List<(string Id, string Path, long Length)> files, int count)
    {
        List<(string Id, string Path, long Length)> representatives = files.GroupBy(static x => System.IO.Path.GetDirectoryName(x.Path)!, StringComparer.OrdinalIgnoreCase)
                                                                           .Select(static g => g.OrderBy(static x => x.Length).ThenBy(static x => x.Id, StringComparer.OrdinalIgnoreCase).ElementAt(g.Count() / 2))
                                                                           .ToList();

        List<(string Id, string Path, long Length)> sample = Spread(representatives, Math.Min(count, representatives.Count));
        sample.AddRange(Spread(files.Except(sample).ToList(), count - sample.Count));
        return sample;
    }

    private static List<(string Id, string Path, long Length)> Spread(List<(string Id, string Path, long Length)> files, int count)
    {
        if (count <= 0 || files.Count == 0)
            return [];

        files.Sort(static (a, b) => a.Length != b.Length ? a.Length.CompareTo(b.Length) : StringComparer.OrdinalIgnoreCase.Compare(a.Id, b.Id));
        return Enumerable.Range(0, count).Select(i => files[(int)((long)i * (files.Count - 1) / Math.Max(count - 1, 1))]).Distinct().ToList();
    }
}