using System.Security.Cryptography.Pkcs;
using System.Text;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class SignedCmsExtensionsTests
{
    [Fact]
    public void GetCounterSignaturesTest()
    {
        string path = Path.Combine(Constants.FilesDir, "Misc/ps1_countersigned.dat");

        using CodeSignFileProvider provider = CodeSignProvider.FromFile(path, new PowerShellScriptFormatHandler(Encoding.UTF8), true);
        SignedCms? cms = provider.GetSignature();
        Assert.NotNull(cms);

        Assert.Single(cms.GetCounterSignatures());
    }
}