using System.Security.Cryptography;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A Mach-O file to sign with codesign and with FastCodeSign, and the options both get.</summary>
/// <param name="Id">The test case name, also the folder name for saved artifacts.</param>
/// <param name="Input">Builds the unsigned (or previously signed) input, lazily, so listing the cases does not compile anything.</param>
/// <param name="Hash">The CodeDirectory digest: codesign's --digest-algorithm and FastCodeSign's <see cref="SignOptions.HashAlgorithm" />.</param>
/// <param name="Identifier">The signing identifier, given to both signers.</param>
/// <param name="Runtime">Enables the hardened runtime: codesign's --options runtime.</param>
/// <param name="Entitlements">The entitlements, or null for none. A bare key is an entitlement set to true.</param>
/// <param name="FastCodeSignRefuses">The exception FastCodeSign must throw, for inputs it rejects on purpose.</param>
/// <param name="BothRefuse">Both signers must refuse the input.</param>
/// <param name="Requirement">Requirements to sign with instead of the default designated requirement: codesign's -r.</param>
/// <param name="DefaultDigest">Neither signer is given the digest, so each picks the CodeDirectories from the deployment targets.</param>
/// <param name="Timestamp">Both signers timestamp the signature with the harness's timestamp authority, SHA-256.</param>
/// <param name="Flags">Option flags besides the runtime: codesign's -o.</param>
/// <param name="RuntimeVersion">The hardened runtime version: codesign's --runtime-version.</param>
/// <param name="AdHoc">Signs ad hoc, without a certificate: codesign's -s -.</param>
/// <param name="Prefix">Put before an implicit identifier without a dot: codesign's --prefix.</param>
/// <param name="FileName">The name of the file both signers sign, which an implicit identifier comes from. A null <paramref name="Identifier" /> leaves the identifier implicit.</param>
/// <param name="Constraints">Launch and library constraints.</param>
/// <param name="PageSize">The code page size: codesign's --pagesize.</param>
/// <param name="ForceLibraryEntitlements">Embeds the entitlements in code that is not an executable: codesign's --force-library-entitlements.</param>
/// <param name="Preserve">What both signers keep from the signature of the input: codesign's --preserve-metadata.</param>
internal sealed record MachCase(string Id, Func<byte[]> Input, KeyKind Key, HashAlgorithmName Hash, string? Identifier = MachCase.DefaultIdentifier, bool Runtime = false, Entitlement[]? Entitlements = null, Type? FastCodeSignRefuses = null, bool BothRefuse = false, CustomRequirement? Requirement = null, bool DefaultDigest = false, bool Timestamp = false, MachObjects.MachObjectSigningFlags Flags = MachObjects.MachObjectSigningFlags.None, string? RuntimeVersion = null, bool AdHoc = false, string? Prefix = null, string FileName = "file", Constraint[]? Constraints = null, int? PageSize = null, bool ForceLibraryEntitlements = false, MachObjects.MachObjectPreserveMetadata Preserve = MachObjects.MachObjectPreserveMetadata.None)
{
    internal const string DefaultIdentifier = "com.fastcodesign.differential";

    public override string ToString() => Id;
}
