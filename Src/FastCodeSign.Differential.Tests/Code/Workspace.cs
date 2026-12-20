namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Scratch files, repository paths and failure artifacts.</summary>
internal static class Workspace
{
    private static readonly Lazy<string> TempRoot = new Lazy<string>(() =>
    {
        string path = Path.Combine(Path.GetTempPath(), $"FastCodeSign-Differential-{Guid.NewGuid():N}");

        // Every case creates scratch files before it can fail, so this runs first: failures from earlier runs must not mix with this run's
        TryDelete(ArtifactsDir);
        Directory.CreateDirectory(path);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => TryDelete(path);
        return path;
    });

    private static readonly Lazy<string> RepoRoot = new Lazy<string>(() =>
    {
        for (DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "FastCodeSign.slnx")))
                return dir.FullName;
        }

        throw new DirectoryNotFoundException("Unable to find the repository root.");
    });

    private static readonly Lazy<string> RunArtifactsDir = new Lazy<string>(() =>
    {
        Directory.CreateDirectory(ArtifactsDir);
        return ArtifactsDir;
    });

    private static readonly Lock ArtifactsLock = new Lock();

    internal static string FilesDir => Path.Combine(RepoRoot.Value, "Files");

    /// <summary>Failed cases save their input and both outputs here, so the files can be compared with other tools.</summary>
    internal static string ArtifactsDir => Path.Combine(RepoRoot.Value, "TestResults", "Differential");

    internal static string NewFile(string extension)
    {
        string dir = Path.Combine(TempRoot.Value, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "file" + extension);
    }

    /// <summary>Deletes the folder <see cref="NewFile" /> created for the file.</summary>
    internal static void Delete(string path) => TryDelete(Path.GetDirectoryName(path)!);

    internal static string SaveArtifacts(string caseId, string extension, params (string Name, byte[]? Data)[] files)
    {
        string folder = string.Concat(caseId.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
        string dir;

        // Two tests can fail on the same case id, so each failure gets its own folder
        lock (ArtifactsLock)
        {
            dir = Path.Combine(RunArtifactsDir.Value, folder);
            for (int i = 2; Directory.Exists(dir); i++)
                dir = Path.Combine(RunArtifactsDir.Value, $"{folder}-{i}");

            Directory.CreateDirectory(dir);
        }

        foreach ((string name, byte[]? data) in files)
        {
            if (data != null)
                File.WriteAllBytes(Path.Combine(dir, name + extension), data);
        }

        return dir;
    }

    private static void TryDelete(string path)
    {
        try
        {
            Directory.Delete(path, true);
        }
        catch (IOException)
        {
            // Best effort; the folder is in the temp directory
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort; the folder is in the temp directory
        }
    }
}