using System.Security.Cryptography;
using Genbox.FastCodeSign.Enums;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>One input signed with one key and file digest by both signers.</summary>
/// <param name="Id">The case name shown in the test explorer, for example "fixture/exe/Rsa2048-SHA256".</param>
/// <param name="Extension">The file extension, which selects the SIP in Windows and the format handler in FastCodeSign.</param>
/// <param name="Input">Creates the unsigned (or previously signed) input.</param>
/// <param name="Key">The signing key.</param>
/// <param name="Hash">The file digest algorithm.</param>
/// <param name="FastCodeSignRefuses">The exception FastCodeSign must throw for an input that Windows signs but FastCodeSign deliberately refuses, such as ANSI scripts that depend on the system code page.</param>
/// <param name="BothRefuse">Set when Windows and FastCodeSign must both refuse the input, such as UTF-16 big-endian scripts.</param>
/// <param name="TimestampHash">When set, both signers request an RFC 3161 timestamp with this digest from <see cref="TimestampAuthority" />.</param>
/// <param name="Append">Both signers add the signature as a nested signature of the existing one, as signtool /as does, instead of replacing it.</param>
/// <param name="Description">The description both signers write, as signtool /d does.</param>
/// <param name="DescriptionUrl">The URL both signers write, as signtool /du does.</param>
/// <param name="PageHashes">Both signers include page hashes, as signtool /ph does.</param>
/// <param name="RemoveParts">When set, the input is already signed and both sides only remove these parts of its signature, as signtool remove /u and /c do.</param>
/// <param name="TimestampIndex">
/// When set, the input is already signed and both sides only timestamp the signature at this index with <paramref name="TimestampHash" />, as signtool timestamp /tp does
/// (SignerTimeStampEx3). With <paramref name="BothRefuse" />, <paramref name="FastCodeSignRefuses" /> is the exception FastCodeSign must refuse it with.
/// </param>
internal sealed record SigningCase(string Id, string Extension, Func<byte[]> Input, KeyKind Key, HashAlgorithmName Hash, Type? FastCodeSignRefuses = null, bool BothRefuse = false, HashAlgorithmName? TimestampHash = null, bool Append = false, int? TimestampIndex = null, string? Description = null, Uri? DescriptionUrl = null, bool PageHashes = false, SignatureParts? RemoveParts = null)
{
    /// <summary>True when the case edits an existing signature instead of signing.</summary>
    internal bool IsEdit => TimestampIndex != null || RemoveParts != null;

    /// <summary>File digest and timestamp digest pairs: equal, weaker and stronger timestamp digests, with RSA and ECDSA signers.</summary>
    internal static readonly (KeyKind Key, HashAlgorithmName Hash, HashAlgorithmName TimestampHash)[] TimestampMatrix =
    [
        (KeyKind.Rsa2048, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA1, HashAlgorithmName.SHA1),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA1, HashAlgorithmName.SHA256),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384),
        (KeyKind.Rsa3072, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512),
        (KeyKind.Rsa4096, HashAlgorithmName.SHA512, HashAlgorithmName.SHA256),
        (KeyKind.EcdsaP256, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256),
        (KeyKind.EcdsaP384, HashAlgorithmName.SHA384, HashAlgorithmName.SHA384)
    ];

    internal static readonly (KeyKind Key, HashAlgorithmName Hash)[] KeyMatrix =
    [
        (KeyKind.Rsa2048, HashAlgorithmName.SHA256),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA1),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA384),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA512),
        (KeyKind.Rsa3072, HashAlgorithmName.SHA256),
        (KeyKind.Rsa4096, HashAlgorithmName.SHA512),
        (KeyKind.EcdsaP256, HashAlgorithmName.SHA256),
        (KeyKind.EcdsaP384, HashAlgorithmName.SHA384)
    ];

    public override string ToString() => Id;
}
