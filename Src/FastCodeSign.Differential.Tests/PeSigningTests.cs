using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs PE files with FastCodeSign and with SignerSignEx3, and requires identical output (RSA) or identical output apart from the signature value (ECDSA).</summary>
[SupportedOSPlatform("windows")]
public class PeSigningTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsWindows() ? PeCases.Ids : ["none"]);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchWindows(string id) => DifferentialRunner.Run(PeCases.Get(id), FileFormat.Pe);
}
