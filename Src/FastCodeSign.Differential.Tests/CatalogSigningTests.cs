using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs catalog files with FastCodeSign and with SignerSignEx3 (the catalog SIP), and requires identical output.</summary>
[SupportedOSPlatform("windows")]
public class CatalogSigningTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsWindows() ? CatalogCases.Ids : ["none"]);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void SignaturesMatchWindows(string id) => DifferentialRunner.Run(CatalogCases.Get(id), FileFormat.Catalog);
}
