using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs cabinet files with FastCodeSign and with SignerSignEx3 (the cabinet SIP), and requires identical output.</summary>
[SupportedOSPlatform("windows")]
public class CabSigningTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsWindows() ? CabCases.Ids : ["none"]);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchWindows(string id) => DifferentialRunner.Run(CabCases.Get(id), FileFormat.Cab);
}
