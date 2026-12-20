using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Runs the same operation through Windows (SignerSignEx3, WinVerifyTrust) and through FastCodeSign's public API.</summary>
[SupportedOSPlatform("windows")]
internal static class Signers
{
    /// <summary>
    /// Signs with SignerSignEx3. With <paramref name="timestampHash" />, it also requests an RFC 3161 timestamp from <see cref="TimestampAuthority" />. With
    /// <paramref name="append" />, it adds the signature as a nested signature of the existing one, as signtool /as does.
    /// </summary>
    internal static byte[] SignWithWindows(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null, IReadOnlyCollection<X509Certificate2>? intermediates = null, TimeStampType timestampType = TimeStampType.Rfc3161, bool append = false, string? description = null, Uri? descriptionUrl = null, bool pageHashes = false)
    {
        // The SIP is picked by extension, so the file needs its real one
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, input);

        using AsymmetricAlgorithm key = SigningKeys.GetPrivateKey(certificate);

        try
        {
            TimeStampConfiguration? timestamp = timestampHash is HashAlgorithmName th ? new TimeStampConfiguration(TimestampAuthority.Instance.Url, th, timestampType) : null;
            ScriptHost.Run(extension, () =>
            {
                AuthenticodeSigner.SignFile(path, certificate, key, hash, timestamp, intermediates is { Count: > 0 } ? intermediates : null, append, description, descriptionUrl, pageHashes);
                return 0;
            });

            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>
    /// Signs with FastCodeSign, with the intermediates in <see cref="SignOptions.AdditionalCertificates" />. With <paramref name="append" />, it adds the signature
    /// as a nested signature of the existing one (<see cref="ExistingSignatureBehavior.Append" />).
    /// </summary>
    internal static byte[] SignWithFastCodeSign(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null, IReadOnlyCollection<X509Certificate2>? intermediates = null, bool append = false, string? description = null, Uri? descriptionUrl = null, bool pageHashes = false)
    {
        SignOptions options = new SignOptions
        {
            Description = description,
            DescriptionUrl = descriptionUrl,
            Certificate = certificate,
            AdditionalCertificates = intermediates,
            HashAlgorithm = hash,
            ExistingSignatureBehavior = append ? ExistingSignatureBehavior.Append : ExistingSignatureBehavior.Replace,

            // Windows sends its timestamp request without a nonce, so send the same request
            Timestamp = timestampHash is HashAlgorithmName th ? new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = th, UseNonce = false } : null
        };

        return pageHashes
            ? CodeSign.SignData(input.ToArray(), options, new PeFormatOptions { PageHashes = true }, "file" + extension).ToArray()
            : CodeSign.SignData(input.ToArray(), options, "file" + extension).ToArray();
    }

    /// <summary>
    /// Removes parts of the primary signature through the file's SIP and CryptMsgControl, as signtool remove /u and /c do. /c keeps the signer certificate. An
    /// unsigned file is refused, as signtool refuses it.
    /// </summary>
    internal static byte[] RemovePartsWithWindows(byte[] input, string extension, SignatureParts parts)
    {
        SignedCms cms = CodeSignProvider.FromData(input.ToArray(), null, "file" + extension).GetSignature() ?? throw new InvalidOperationException("The file is not signed.");
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, input);

        try
        {
            byte[][]? keep = (parts & SignatureParts.Certificates) != SignatureParts.None ? [.. cms.SignerInfos.Cast<SignerInfo>().Select(x => x.Certificate!.RawData)] : null;
            ScriptHost.Run(extension, () =>
            {
                AuthenticodeEditor.RemoveSignatureParts(path, (parts & SignatureParts.UnsignedAttributes) != SignatureParts.None, keep);
                return 0;
            });

            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>Timestamps the signature at <paramref name="index" /> of a signed file with SignerTimeStampEx3, as signtool timestamp /tr /td /tp does.</summary>
    internal static byte[] TimestampWithWindows(byte[] input, string extension, HashAlgorithmName timestampHash, int index)
    {
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, input);

        try
        {
            ScriptHost.Run(extension, () =>
            {
                AuthenticodeSigner.TimestampFile(path, new TimeStampConfiguration(TimestampAuthority.Instance.Url, timestampHash, TimeStampType.Rfc3161), (uint)index);
                return 0;
            });

            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>Timestamps the signature at <paramref name="index" /> of a signed file with <see cref="CodeSign.TimestampData" />, without a nonce, as Windows asks.</summary>
    internal static byte[] TimestampWithFastCodeSign(byte[] input, string extension, HashAlgorithmName timestampHash, int index) => CodeSign.TimestampData(input.ToArray(), new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = timestampHash, UseNonce = false }, index, "file" + extension).ToArray();

    /// <summary>True when WinVerifyTrust accepts the signature and digest. The test certificates are self-signed, so an untrusted root is expected.</summary>
    internal static bool WindowsAcceptsIntegrity(byte[] data, string extension, out WinVerifyTrustResult result)
    {
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, data);

        try
        {
            result = ScriptHost.Run(extension, () => AuthenticodeVerifier.VerifyFile(path));
        }
        finally
        {
            Workspace.Delete(path);
        }

        return result is WinVerifyTrustResult.SUCCESS or WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT;
    }

    /// <summary>Verifies with FastCodeSign, trusting the root of <paramref name="certificate" />, the test timestamp authority and <paramref name="otherRoots" />.</summary>
    internal static CodeSignVerificationResult VerifyWithFastCodeSign(byte[] data, string extension, X509Certificate2 certificate, IEnumerable<X509Certificate2>? otherRoots = null)
    {
        CodeSignVerificationOptions options = new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [SigningKeys.GetRoot(certificate), TimestampAuthority.Instance.Certificate, .. otherRoots ?? []],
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