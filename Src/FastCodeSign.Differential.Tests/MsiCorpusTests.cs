using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests;

// Real installer files: see Corpus.Msi and CorpusChecks
[SupportedOSPlatform("windows")]
public class MsiCorpusTests
{
    private const string Skip = "Needs Windows and installer files in the corpus";

    public static bool IsAvailable => OperatingSystem.IsWindows() && Corpus.Msi.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(IsAvailable ? Corpus.Msi.Ids : ["none"]);

    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void ExistingSignatureIsJudgedLikeWindows(string id) => CorpusChecks.ExistingSignatureIsJudgedLikeWindows(Corpus.Msi, id);

    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void SignsLikeWindows(string id) => CorpusChecks.SignsLikeWindows(Corpus.Msi, id, FileFormat.Msi);

    // The installer may come out with another sector layout, so the entries are compared rather than the bytes
    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void TimestampsLikeWindows(string id) => CorpusChecks.TimestampsLikeWindows(Corpus.Msi, id, CompareEntries);

    // An edit signs nothing new, and the test timestamp authority answers equal requests with equal tokens, so every stream must be the same
    private static void CompareEntries(byte[] windows, byte[] ours, List<string> failures)
    {
        IReadOnlyList<CompoundFileEntry> w = ReadEntries(windows);
        IReadOnlyList<CompoundFileEntry> o = ReadEntries(ours);

        static string Name(CompoundFileEntry entry) => entry.Path.Replace("\u0005", "\\5", StringComparison.Ordinal);

        if (!w.Select(x => x.Path).SequenceEqual(o.Select(x => x.Path), StringComparer.Ordinal))
        {
            failures.Add($"The installer entries differ: Windows [{string.Join(", ", w.Select(Name))}], FastCodeSign [{string.Join(", ", o.Select(Name))}].");
            return;
        }

        for (int i = 0; i < w.Count; i++)
        {
            if (w[i].IsStorage != o[i].IsStorage || w[i].Clsid != o[i].Clsid)
                failures.Add($"The installer entry {Name(w[i])} differs in type or class.");
            else if (!w[i].Data.AsSpan().SequenceEqual(o[i].Data))
                failures.Add($"The installer stream {Name(w[i])} differs (Windows {w[i].Data.Length} bytes, FastCodeSign {o[i].Data.Length}).");
        }
    }

    private static IReadOnlyList<CompoundFileEntry> ReadEntries(byte[] data)
    {
        string path = Workspace.NewFile(Corpus.Msi.Extension);
        try
        {
            File.WriteAllBytes(path, data);
            return CompoundFileReader.Read(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }
}
