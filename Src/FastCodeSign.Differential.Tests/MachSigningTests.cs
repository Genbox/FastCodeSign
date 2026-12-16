using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs Mach-O files with FastCodeSign and with codesign, and requires identical output apart from the signing time and the signature value.</summary>
[SupportedOSPlatform("macos")]
public class MachSigningTests
{
    public static bool IsMac => MacTools.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsMacOS() ? MachCases.Ids : ["none"]);

    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchCodesign(string id) => _ = MacDifferentialRunner.Run(MachCases.Get(id));
}
