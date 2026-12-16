using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs PowerShell scripts with FastCodeSign and with SignerSignEx3 (the PowerShell SIP), and requires identical output.</summary>
[SupportedOSPlatform("windows")]
public class ScriptSigningTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsWindows() ? ScriptCases.Ids : ["none"]);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchWindows(string id) => DifferentialRunner.Run(ScriptCases.Get(id), FileFormat.Script);
}
