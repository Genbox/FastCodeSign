using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Runs the same operation through Windows (SignerSignEx3, WinVerifyTrust) and through FastCodeSign's public API.</summary>
[SupportedOSPlatform("windows")]
internal static class Signers
{
    /// <summary>Signs with SignerSignEx3. With <paramref name="timestampHash" />, it also requests an RFC 3161 timestamp from <see cref="TimestampAuthority" />.</summary>
    internal static byte[] SignWithWindows(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null)
    {
        // The SIP is picked by extension, so the file needs its real one
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, input);

        using AsymmetricAlgorithm key = SigningKeys.GetPrivateKey(certificate);
        try
        {
            TimeStampConfiguration? timestamp = timestampHash is HashAlgorithmName th ? new TimeStampConfiguration(TimestampAuthority.Instance.Url, th, TimeStampType.Rfc3161) : null;
            AuthenticodeSigner.SignFile(path, certificate, key, hash, timestamp);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    internal static byte[] SignWithFastCodeSign(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null)
    {
        SignOptions options = new SignOptions
        {
            Certificate = certificate,
            HashAlgorithm = hash,
            ExistingSignatureBehavior = ExistingSignatureBehavior.Replace,
            Timestamp = timestampHash is HashAlgorithmName th ? new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = th } : null
        };

        return CodeSign.SignData(input.ToArray(), options, "file" + extension).ToArray();
    }

    /// <summary>True when WinVerifyTrust accepts the signature and digest. The test certificates are self-signed, so an untrusted root is expected.</summary>
    internal static bool WindowsAcceptsIntegrity(byte[] data, string extension, out WinVerifyTrustResult result)
    {
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, data);

        try
        {
            result = AuthenticodeVerifier.VerifyFile(path);
        }
        finally
        {
            Workspace.Delete(path);
        }

        return result is WinVerifyTrustResult.SUCCESS or WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT;
    }

    internal static CodeSignVerificationResult VerifyWithFastCodeSign(byte[] data, string extension, X509Certificate2 certificate)
    {
        CodeSignVerificationOptions options = new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate, TimestampAuthority.Instance.Certificate],
            RevocationMode = X509RevocationMode.NoCheck
        };

        CodeSignProvider provider = CodeSignProvider.FromData(data.ToArray(), null, "file" + extension);
        return provider.VerifySignature(options);
    }

    /// <summary>True when FastCodeSign reports a valid signature. Exceptions count as a rejection, but are reported.</summary>
    internal static bool FastCodeSignAcceptsIntegrity(byte[] data, string extension, X509Certificate2 certificate, out string detail)
    {
        try
        {
            CodeSignVerificationResult result = VerifyWithFastCodeSign(data, extension, certificate);
            detail = $"{result.IntegrityStatus} {result.Diagnostic}".Trim();
            return result.IntegrityStatus == SignatureIntegrityStatus.Valid;
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            detail = $"threw {ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }
}
