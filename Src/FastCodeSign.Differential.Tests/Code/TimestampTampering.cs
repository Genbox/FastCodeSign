using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

[SupportedOSPlatform("windows")]
internal static class TimestampTampering
{
    // szOID_RFC3161_counterSign, DER encoded
    private static readonly byte[] CounterSignOid = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];

    // The test certificates are self-signed, so this is WinVerifyTrust's "the signature is good"
    private static readonly WinVerifyTrustResult[] Accepted = [WinVerifyTrustResult.SUCCESS, WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT];

    // What WinVerifyTrust returns, observed on Windows 10 21H2, when the token's message imprint is not the digest of the signature value (NTE_BAD_UID)
    private static readonly WinVerifyTrustResult[] ImprintMismatch = [(WinVerifyTrustResult)0x80090002];

    // ... and when the token's own signature does not verify (STATUS_INVALID_SIGNATURE)
    private static readonly WinVerifyTrustResult[] TokenSignatureInvalid = [(WinVerifyTrustResult)0xC000A000];

    internal static readonly TimestampMutation[] Mutations =
    [
        new TimestampMutation("timestamp removed", i => EditCms(i, cms =>
        {
            SignedCms signed = Decode(cms);
            SignerInfo signer = signed.SignerInfos[0];
            signer.RemoveUnsignedAttribute(signer.UnsignedAttributes[0].Values[0]);
            return signed.Encode();
        }), TimestampVerificationStatus.Absent, Accepted),

        // An unknown unsigned attribute is not a timestamp, so the signature is untimestamped
        new TimestampMutation("timestamp attribute type changed", i => EditCms(i, cms =>
        {
            int at = Unique(cms, CounterSignOid);
            cms[(at + CounterSignOid.Length) - 1] = 0x02;
            return cms;
        }), TimestampVerificationStatus.Absent, Accepted),

        // A valid token for another signature: its message imprint does not match this signature value
        new TimestampMutation("timestamp from another signature", i => EditCms(i, cms =>
        {
            byte[] other = CmsFile.GetCms(Sign(Other(i), i.Extension, i.SignedByWindows), i.Extension);
            SignedCms signed = Decode(cms);
            SignerInfo signer = signed.SignerInfos[0];
            signer.RemoveUnsignedAttribute(signer.UnsignedAttributes[0].Values[0]);
            signer.AddUnsignedAttribute(Decode(other).SignerInfos[0].UnsignedAttributes[0].Values[0]);
            return signed.Encode();
        }), TimestampVerificationStatus.Invalid, ImprintMismatch),

        new TimestampMutation("timestamp message imprint byte flipped", i => EditCms(i, cms =>
        {
            byte[] imprint = Token(cms).TokenInfo.GetMessageHash().ToArray();
            cms[Unique(cms, imprint) + (imprint.Length / 2)] ^= 0x01;
            return cms;
        }), TimestampVerificationStatus.Invalid, ImprintMismatch),

        new TimestampMutation("timestamp signature byte flipped", i => EditCms(i, cms =>
        {
            byte[] signature = CmsComparer.SignedData.Read(Token(cms).AsSignedCms().Encode()).Signers[0].Signature;
            cms[Unique(cms, signature) + (signature.Length / 2)] ^= 0x01;
            return cms;
        }), TimestampVerificationStatus.Invalid, TokenSignatureInvalid)
    ];

    /// <summary>PE files and scripts, each signed and timestamped once by FastCodeSign and once by Windows, with RSA-2048, SHA-256 and a SHA-256 timestamp.</summary>
    internal static IEnumerable<TimestampedInput> Inputs()
    {
        List<(string Name, string Extension, byte[] Unsigned)> unsigned =
        [
            .. PeCases.TamperInputs().Where(x => x.Name.StartsWith("fixture/", StringComparison.Ordinal)).Select(x => (x.Name, x.Extension, x.Data)),
            ("ps1 utf8-bom", ".ps1", [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(ScriptCases.Text(".ps1", false, "\r\n", true))]),
            ("ps1 utf16le-bom", ".ps1", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(ScriptCases.Text(".ps1", false, "\r\n", true))]),
            ("ps1xml utf8-bom", ".ps1xml", [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(ScriptCases.Text(".ps1xml", false, "\r\n", true))])
        ];

        foreach ((string name, string ext, byte[] data) in unsigned)
        {
            yield return new TimestampedInput($"{name}, FastCodeSign", ext, data, Sign(data, ext, false), false);
            yield return new TimestampedInput($"{name}, Windows", ext, data, Sign(data, ext, true), true);
        }
    }

    internal static byte[] Sign(byte[] data, string extension, bool windows)
    {
        X509Certificate2 key = SigningKeys.Get(KeyKind.Rsa2048);
        return windows
            ? Signers.SignWithWindows(data, extension, key, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256)
            : Signers.SignWithFastCodeSign(data, extension, key, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256);
    }

    /// <summary>The same input with different content, so its signature value, and the timestamp's message imprint, differ.</summary>
    private static byte[] Other(TimestampedInput input)
    {
        if (CmsFile.IsPe(input.Extension))
            return [.. input.Unsigned, .. Enumerable.Repeat((byte)0xCC, 8)];

        // A blank line after the first line: the XML declaration must stay first
        (Encoding encoding, int bom) = input.Unsigned is [0xFF, 0xFE, ..] ? (Encoding.Unicode, 2) : (Encoding.UTF8, 3);
        string text = encoding.GetString(input.Unsigned, bom, input.Unsigned.Length - bom);
        int line = text.IndexOf('\n', StringComparison.Ordinal) + 1;
        return [.. input.Unsigned.AsSpan(0, bom), .. encoding.GetBytes(text[..line] + "\r\n" + text[line..])];
    }

    private static byte[] EditCms(TimestampedInput input, Func<byte[], byte[]> edit) => CmsFile.ReplaceCms(input.Signed, input.Extension, edit(CmsFile.GetCms(input.Signed, input.Extension)));

    private static SignedCms Decode(byte[] cms)
    {
        SignedCms signed = new SignedCms();
        signed.Decode(cms);
        return signed;
    }

    private static Rfc3161TimestampToken Token(byte[] cms)
    {
        byte[] encoded = Decode(cms).SignerInfos[0].UnsignedAttributes[0].Values[0].RawData;
        if (!Rfc3161TimestampToken.TryDecode(encoded, out Rfc3161TimestampToken? token, out _))
            throw new InvalidDataException("The unsigned attribute is not an RFC 3161 token.");

        return token;
    }

    /// <summary>The offset of <paramref name="value" />, which must occur exactly once, so a mutation cannot change something else by accident.</summary>
    private static int Unique(byte[] data, byte[] value)
    {
        int at = data.AsSpan().IndexOf(value);
        if (at < 0 || data.AsSpan(at + 1).IndexOf(value) >= 0)
            throw new InvalidDataException("The value is not found exactly once in the CMS.");

        return at;
    }
}