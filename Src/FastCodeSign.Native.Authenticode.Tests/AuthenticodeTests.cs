using System.Runtime.Versioning;
using System.Security.Cryptography;
using static Genbox.FastCodeSign.Native.Authenticode.Tests.Code.Constants;

namespace Genbox.FastCodeSign.Native.Authenticode.Tests;

[SupportedOSPlatform("windows")]
public class AuthenticodeTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    // The fixtures are signed by the self-signed FastCodeSignature certificate. WinVerifyTrust reports
    // CERT_E_UNTRUSTEDROOT after it has checked the signature, unless that certificate is a trusted root.
    private static void SkipIfTestRootUntrusted(WinVerifyTrustResult result) =>
        Assert.SkipWhen(result == WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT, "The FastCodeSignature test certificate is not a trusted root on this machine.");

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("Signed/WinPe/exe_signed.dat", WinVerifyTrustResult.SUCCESS)]
    [InlineData("Unsigned/WinPe/exe_unsigned.dat", WinVerifyTrustResult.TRUST_E_NOSIGNATURE)]
    public void VerifyFile(string fileName, WinVerifyTrustResult expected)
    {
        string path = Path.Combine(FilesDir, fileName);
        WinVerifyTrustResult result = AuthenticodeVerifier.VerifyFile(path);
        SkipIfTestRootUntrusted(result);
        Assert.Equal(expected, result);
    }

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("exe_signed.dat", "CN=FastCodeSignature")]
    public void VerifyFileExt(string fileName, string expectedSigner)
    {
        string path = Path.Combine(FilesDir, "Signed/WinPe/", fileName);
        WinVerifyTrustResult result = AuthenticodeVerifier.VerifyFileExt(path, out string? signer, out byte[]? certificate);
        SkipIfTestRootUntrusted(result);
        Assert.Equal(WinVerifyTrustResult.SUCCESS, result);

        Assert.NotNull(signer);
        Assert.NotNull(certificate);

        Assert.Equal(expectedSigner, signer);
    }

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("exe_signed.dat", "19de46d7639244c10615417b61884037ec73ccf3", "0fd6baa83538304cb6de2d149015acc0da268c8d0cc285176aa6382329ec1aa0")]
    [InlineData("dll_signed.dat", "552f527b80611c4d8447fa73df95cd2c87224704", "b3f5fef5abce2b00c2eaa68a40dfaecb6731069410f4a4a2a6e67512b005aa3c")]
    public void GetHash(string fileName, string expectedSha1, string expectedSha256)
    {
        string path = Path.Combine(FilesDir, "Signed/WinPe/", fileName);
        byte[] sha1Hash = AuthenticodeVerifier.GetPeHash(path, HashAlgorithmName.SHA1);
        Assert.Equal(expectedSha1, Convert.ToHexString(sha1Hash).ToLowerInvariant());

        byte[] sha256Hash = AuthenticodeVerifier.GetPeHash(path, HashAlgorithmName.SHA256);
        Assert.Equal(expectedSha256, Convert.ToHexString(sha256Hash).ToLowerInvariant());
    }

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData(@"C:\Windows\regedit.exe", WinVerifyTrustResult.SUCCESS)]
    public void VerifyFileWithCab(string fileName, WinVerifyTrustResult expectedRes)
    {
        Assert.SkipUnless(File.Exists(fileName), $"File not found: {fileName}");

        Assert.Equal(expectedRes, AuthenticodeVerifier.VerifyFileWithCab(fileName, out byte[] hash));
        Assert.NotEmpty(hash);
    }

    [Fact(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    public void VerifyFile_WithRevocationOption_DoesNotThrowForMissingSignature()
    {
        string path = Path.Combine(FilesDir, "Unsigned/WinPe/exe_unsigned.dat");
        Assert.Equal(WinVerifyTrustResult.TRUST_E_NOSIGNATURE, AuthenticodeVerifier.VerifyFile(path, true));
    }
}