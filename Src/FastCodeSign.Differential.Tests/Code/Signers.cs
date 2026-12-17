using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;

using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Runs the same operation through Windows (SignerSignEx3, WinVerifyTrust) and through FastCodeSign's public API.</summary>
[SupportedOSPlatform("windows")]
internal static class Signers
{
    /// <summary>Signs with SignerSignEx3. With <paramref name="timestampHash" />, it also requests an RFC 3161 timestamp from <see cref="TimestampAuthority" />.</summary>
    internal static byte[] SignWithWindows(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null, IReadOnlyCollection<X509Certificate2>? intermediates = null, TimeStampType timestampType = TimeStampType.Rfc3161)
    {
        // The SIP is picked by extension, so the file needs its real one
        string path = Workspace.NewFile(extension);
        File.WriteAllBytes(path, input);

        using AsymmetricAlgorithm key = SigningKeys.GetPrivateKey(certificate);
        try
        {
            TimeStampConfiguration? timestamp = timestampHash is HashAlgorithmName th ? new TimeStampConfiguration(TimestampAuthority.Instance.Url, th, timestampType) : null;
            AuthenticodeSigner.SignFile(path, certificate, key, hash, timestamp, intermediates is { Count: > 0 } ? intermediates : null);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>
    /// Adds the signature of <paramref name="inner" /> to that of <paramref name="outer" /> as a nested signature, as signtool /as does: a SPC_NESTED_SIGNATURE_OBJID
    /// (1.3.6.1.4.1.311.2.4.1) unsigned attribute of the outer signer, which the outer signature does not cover. SignerSignEx3 does not take SIG_APPEND together
    /// with the signing callback the harness signs through. Both files must be the same PE file, each with one signature at its end.
    /// </summary>
    internal static byte[] Nest(byte[] outer, byte[] inner)
    {
        PeLayout layout = PeLayout.Read(outer);
        int table = (int)layout.CertTableOffset;

        SignedCms cms = new SignedCms();
        cms.Decode(layout.GetFirstCms(outer));
        cms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData("1.3.6.1.4.1.311.2.4.1", PeLayout.Read(inner).GetFirstCms(inner)));
        byte[] encoded = cms.Encode();

        // Keep the WIN_CERTIFICATE length as SignerSignEx3 wrote it: with or without the padding to 8 bytes
        bool paddedLength = ReadUInt32LittleEndian(outer.AsSpan(table)) % 8 == 0;
        int length = 8 + encoded.Length;
        int padded = (length + 7) & ~7;

        byte[] result = new byte[table + padded];
        outer.AsSpan(0, table).CopyTo(result);
        WriteUInt32LittleEndian(result.AsSpan(table), (uint)(paddedLength ? padded : length));
        outer.AsSpan(table + 4, 4).CopyTo(result.AsSpan(table + 4)); // wRevision and wCertificateType
        encoded.CopyTo(result.AsSpan(table + 8));
        WriteUInt32LittleEndian(result.AsSpan(layout.SecurityDirectoryOffset + 4), (uint)padded);

        // A valid input needs the CheckSum of its new bytes. SignerSignEx3 does not recompute the CheckSum of a file it signs again, but adjusts the one stored
        // for the bytes it changes, so a stale one would carry over into its output.
        WriteUInt32LittleEndian(result.AsSpan(layout.ChecksumOffset), Checksum(result, layout.ChecksumOffset));
        return result;
    }

    /// <summary>The PE CheckSum (ImageHlp's CheckSumMappedFile): the 16-bit one's complement sum of the file's words, without the CheckSum, plus the file length.</summary>
    private static uint Checksum(byte[] data, int checksumOffset)
    {
        uint sum = 0;
        for (int i = 0; i < data.Length; i += 2)
        {
            if (i == checksumOffset || i == checksumOffset + 2)
                continue;

            sum += i + 1 < data.Length ? ReadUInt16LittleEndian(data.AsSpan(i)) : data[i];
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (uint)(((sum & 0xFFFF) + (sum >> 16)) + data.Length);
    }

    /// <summary>Signs with FastCodeSign, with the intermediates in <see cref="SignOptions.AdditionalCertificates" />.</summary>
    internal static byte[] SignWithFastCodeSign(byte[] input, string extension, X509Certificate2 certificate, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null, IReadOnlyCollection<X509Certificate2>? intermediates = null)
    {
        SignOptions options = new SignOptions
        {
            Certificate = certificate,
            AdditionalCertificates = intermediates,
            HashAlgorithm = hash,
            ExistingSignatureBehavior = ExistingSignatureBehavior.Replace,
            // Windows sends its timestamp request without a nonce, so send the same request
            Timestamp = timestampHash is HashAlgorithmName th ? new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = th, UseNonce = false } : null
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
            CustomTrustRoots = [SigningKeys.GetRoot(certificate), TimestampAuthority.Instance.Certificate],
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
