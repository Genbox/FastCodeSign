using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Tools.Win.Generators;

// This tool creates signed executables files for Windows.

[SupportedOSPlatform("windows")]
internal static class FixtureSigner
{
    internal static void Generate(string directory, X509Certificate2 cert)
    {
        using RSA rsa = cert.GetRSAPrivateKey()!;

        foreach (string file in Directory.GetFiles(directory, "*_unsigned.dat", SearchOption.TopDirectoryOnly))
            SignFile(file, cert, rsa);
    }

    private static void SignFile(string unsigned, X509Certificate2 cert, RSA rsa)
    {
        Console.WriteLine($"Signing {unsigned}");

        //Get the extension (needed by authenticode to determine SIP provider)
        string name = Path.GetFileName(unsigned);
        string ext = name[..name.IndexOf('_', StringComparison.Ordinal)];

        string signed = $"{unsigned.Replace("unsigned", "signed", StringComparison.Ordinal)}.{ext}";
        File.Copy(unsigned, signed, true);
        AuthenticodeSigner.SignFile(signed, cert, rsa, HashAlgorithmName.SHA256, null);

        //Rename the file back to .dat now that it is signed
        string newName = signed[..signed.LastIndexOf('.')];
        File.Move(signed, newName, true);
    }
}