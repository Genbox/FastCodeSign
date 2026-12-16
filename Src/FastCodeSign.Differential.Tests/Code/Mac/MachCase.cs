using System.Security.Cryptography;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A Mach-O file to sign with codesign and with FastCodeSign, and the options both get.</summary>
/// <param name="Id">The test case name, also the folder name for saved artifacts.</param>
/// <param name="Input">Builds the unsigned (or previously signed) input, lazily, so listing the cases does not compile anything.</param>
/// <param name="Hash">The CodeDirectory digest: codesign's --digest-algorithm and FastCodeSign's <see cref="SignOptions.HashAlgorithm" />.</param>
/// <param name="Identifier">The signing identifier, given to both signers.</param>
/// <param name="Runtime">Enables the hardened runtime: codesign's --options runtime.</param>
/// <param name="Entitlements">Entitlement keys, each set to true, or null for none.</param>
/// <param name="FastCodeSignRefuses">The exception FastCodeSign must throw, for inputs it rejects on purpose.</param>
/// <param name="BothRefuse">Both signers must refuse the input.</param>
internal sealed record MachCase(string Id, Func<byte[]> Input, KeyKind Key, HashAlgorithmName Hash, string Identifier = MachCase.DefaultIdentifier, bool Runtime = false, string[]? Entitlements = null, Type? FastCodeSignRefuses = null, bool BothRefuse = false)
{
    internal const string DefaultIdentifier = "com.fastcodesign.differential";

    public override string ToString() => Id;
}
