using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs installer files with FastCodeSign and with SignerSignEx3 (the Windows Installer SIP), and requires the same streams and equal signatures.</summary>
[SupportedOSPlatform("windows")]
public class MsiSigningTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsWindows() ? MsiCases.Ids : ["none"]);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchWindows(string id) => DifferentialRunner.Run(MsiCases.Get(id), FileFormat.Msi);
}
