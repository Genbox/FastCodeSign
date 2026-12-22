using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Genbox.FastCodeSign.Native.Authenticode.Tests.Code.Constants;

namespace Genbox.FastCodeSign.Native.Authenticode.Tests;

[SupportedOSPlatform("windows")]
public class SigningCallbackTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    // Signing is called back from native code, which an exception must not pass through, whatever its type
    [Fact(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    public void KeyExceptionIsRethrown()
    {
        string path = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.exe");

        try
        {
            File.Copy(Path.Combine(FilesDir, "Unsigned/WinPe/exe_unsigned.dat"), path);
            using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(FilesDir, "FastCodeSign.pfx"), "password");
            using RSA key = new UnavailableKey();

            InvalidOperationException exception = Assert.Throws<InvalidOperationException>(() => AuthenticodeSigner.SignFile(path, certificate, key, HashAlgorithmName.SHA256, null, null));

            Assert.IsType<HttpRequestException>(exception.InnerException);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private sealed class UnavailableKey : RSA
    {
        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) => throw new HttpRequestException("The key service is unavailable.");
        public override RSAParameters ExportParameters(bool includePrivateParameters) => throw new NotSupportedException();
        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();
    }
}
