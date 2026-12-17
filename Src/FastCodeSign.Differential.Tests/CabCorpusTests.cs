using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Differential.Tests;

// Real cabinet files: see Corpus.Cab and CorpusChecks
[SupportedOSPlatform("windows")]
public class CabCorpusTests
{
    private const string Skip = "Needs Windows and cabinet files in the corpus";

    public static bool IsAvailable => OperatingSystem.IsWindows() && Corpus.Cab.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(IsAvailable ? Corpus.Cab.Ids : ["none"]);

    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void ExistingSignatureIsJudgedLikeWindows(string id) => CorpusChecks.ExistingSignatureIsJudgedLikeWindows(Corpus.Cab, id);

    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void SignsLikeWindows(string id) => CorpusChecks.SignsLikeWindows(Corpus.Cab, id, FileFormat.Cab);

    [Theory(Skip = Skip, SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void TimestampsLikeWindows(string id) => CorpusChecks.TimestampsLikeWindows(Corpus.Cab, id, CompareBytes);

    // An edit signs nothing new, and the test timestamp authority answers equal requests with equal tokens, so the cabinets must be byte for byte the same
    private static void CompareBytes(byte[] windows, byte[] ours, List<string> failures)
    {
        if (windows.AsSpan().SequenceEqual(ours))
            return;

        int offset = windows.AsSpan().CommonPrefixLength(ours);
        (int signatureOffset, int signatureSize) = CabCases.GetSignature(windows);
        string where = offset >= signatureOffset && offset < signatureOffset + signatureSize ? $"in the signature, at 0x{offset - signatureOffset:X} of it" : "outside the signature";
        failures.Add($"The cabinets differ at 0x{offset:X}, {where} (Windows {windows.Length} bytes, FastCodeSign {ours.Length}).");
    }
}
