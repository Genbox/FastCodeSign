using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// An application bundle to sign with codesign --deep and with FastCodeSign. <paramref name="Build" /> writes it at the path it is given. With
/// <paramref name="DefaultDigest" />, neither signer is given the digest, so each chooses the CodeDirectories from the deployment targets; otherwise both use SHA-256.
/// </summary>
internal sealed record BundleCase(string Id, Action<string> Build, bool Runtime = false, Entitlement[]? Entitlements = null, bool DefaultDigest = false, bool AdHoc = false, string? Identifier = null, string? Prefix = null, Constraint[]? Constraints = null, int? PageSize = null, Action<string>? Presign = null, bool KeepNested = false, bool BothRefuse = false, MachObjectPreserveMetadata Preserve = MachObjectPreserveMetadata.None)
{
    public override string ToString() => Id;
}