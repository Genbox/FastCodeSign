using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Removes Mach-O signatures with FastCodeSign and with codesign --remove-signature, and requires identical files.</summary>
[SupportedOSPlatform("macos")]
public class MachRemovalTests
{
    public static bool IsMac => MacTools.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsMacOS() ? MachRemoval.Ids : ["none"]);

    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(Cases))]
    public void RemovalMatchesCodesign(string id) => MachRemoval.Run(id);
}
