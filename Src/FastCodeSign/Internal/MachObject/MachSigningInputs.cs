using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal sealed record MachSigningInputs
{
    internal MachSigningInputs(SignOptions signOptions, string identifier, string? teamId, MachObjectSigningFlags flags, Requirements? requirements = null, Entitlements? entitlements = null)
    {
        X509Certificate2 certificate = signOptions.Certificate;
        Identifier = identifier;
        TeamId = teamId ?? (certificate.IsAppleDeveloperCertificate() ? certificate.GetTeamId() : null);
        DirectoryFlags = GetCodeDirectoryFlags(flags);
        RequirementBytes = (requirements ?? DefaultRequirements(identifier, signOptions)).ToArray();
        SegmentFlags = entitlements == null ? ExecSegFlags.MainBinary : GetExecSegFlags(entitlements);
        EntitlementsXml = entitlements?.EncodeAsXml();
        EntitlementsDer = entitlements?.EncodeAsDer();
    }

    internal string Identifier { get; }
    internal string? TeamId { get; }
    internal CdFlags DirectoryFlags { get; }
    internal ExecSegFlags SegmentFlags { get; }
    internal ReadOnlyMemory<byte> RequirementBytes { get; }
    internal ReadOnlyMemory<byte> EntitlementsXml { get; }
    internal ReadOnlyMemory<byte> EntitlementsDer { get; }
    internal ReadOnlyMemory<byte> Resources { get; init; }
    internal ReadOnlyMemory<byte> Info { get; init; }

    internal static Requirements DefaultRequirements(string identifier, SignOptions signOptions) => signOptions.Certificate.IsAppleDeveloperCertificate()
        ? Requirements.CreateAppleDevDefault(identifier, signOptions.Certificate)
        : Requirements.CreateDefault(identifier, signOptions.Certificate, signOptions.AdditionalCertificates);

    private static ExecSegFlags GetExecSegFlags(Entitlements entitlements)
    {
        ExecSegFlags flags = ExecSegFlags.MainBinary;

        // FCS-005: ExecSeg permissions require the exact case-sensitive entitlement key with boolean true.
        if (entitlements.IsEnabled("get-task-allow")) flags |= ExecSegFlags.AllowUnsigned;
        if (entitlements.IsEnabled("run-unsigned-code")) flags |= ExecSegFlags.AllowUnsigned;
        if (entitlements.IsEnabled("com.apple.private.cs.debugger")) flags |= ExecSegFlags.Debugger;
        if (entitlements.IsEnabled("dynamic-codesigning")) flags |= ExecSegFlags.Jit;
        if (entitlements.IsEnabled("com.apple.private.skip-library-validation")) flags |= ExecSegFlags.SkipLibraryValidation;
        if (entitlements.IsEnabled("com.apple.private.amfi.can-load-cdhash")) flags |= ExecSegFlags.CanLoadCdHash;
        if (entitlements.IsEnabled("com.apple.private.amfi.can-execute-cdhash")) flags |= ExecSegFlags.CanExecuteCdHash;

        return flags;
    }

    private static CdFlags GetCodeDirectoryFlags(MachObjectSigningFlags flags) => flags switch
    {
        MachObjectSigningFlags.None => CdFlags.None,
        MachObjectSigningFlags.HardenedRuntime => CdFlags.Runtime,
        _ => throw new ArgumentOutOfRangeException(nameof(flags))
    };
}