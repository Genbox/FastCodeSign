using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Tools.Win.Generators;

namespace Genbox.FastCodeSign.Tools.Win;

internal static class Program
{
    private static void Main()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("This tool only runs on Windows");

        using X509Certificate2 cert = X509CertificateLoader.LoadPkcs12FromFile("FastCodeSign.pfx", "password");

        FixtureSigner.Generate("PowerShell", cert);
        PowerShellVectors.Generate(cert);
        FixtureSigner.Generate("WinPe", cert);
    }
}