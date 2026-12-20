using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal sealed record MachSigningInputs
{
    private const MachObjectSigningFlags AllFlags = MachObjectSigningFlags.HardenedRuntime | MachObjectSigningFlags.Kill | MachObjectSigningFlags.Hard | MachObjectSigningFlags.Host | MachObjectSigningFlags.Expires | MachObjectSigningFlags.LibraryValidation;

    internal MachSigningInputs(SignOptions signOptions, string identifier, string? teamId, MachObjectSigningFlags flags, Requirements? requirements = null, Entitlements? entitlements = null)
    {
        X509Certificate2? certificate = signOptions.Certificate;
        Identifier = identifier;
        TeamId = teamId ?? (certificate != null && certificate.IsAppleDeveloperCertificate() ? certificate.GetTeamId() : null);
        DirectoryFlags = GetCodeDirectoryFlags(flags) | (certificate == null ? CdFlags.Adhoc : CdFlags.None);
        RequirementBytes = (requirements ?? DefaultRequirements(identifier, signOptions)).ToArray();
        SegmentFlags = entitlements == null ? ExecSegFlags.MainBinary : GetExecSegFlags(entitlements.IsEnabled);
        EntitlementsXml = entitlements?.EncodeAsXml();
        EntitlementsDer = entitlements?.EncodeAsDer();
    }

    internal string Identifier { get; }
    internal string? TeamId { get; }
    internal CdFlags DirectoryFlags { get; init; }
    internal ExecSegFlags SegmentFlags { get; init; }
    internal ReadOnlyMemory<byte> RequirementBytes { get; init; }
    internal ReadOnlyMemory<byte> EntitlementsXml { get; init; }
    internal ReadOnlyMemory<byte> EntitlementsDer { get; init; }
    internal ReadOnlyMemory<byte> Resources { get; init; }
    internal ReadOnlyMemory<byte> Info { get; init; }

    /// <summary>The hardened runtime version (--runtime-version), encoded. Zero takes the SDK version of each file.</summary>
    internal uint RuntimeVersion { get; init; }

    /// <summary>The code page size (--pagesize): 0 for one page of all of the code, or a power of two.</summary>
    internal int PageSize
    {
        get;
        init => field = value is 0 || (value is >= 2 and <= 1 << 30 && int.IsPow2(value)) ? value : throw new ArgumentOutOfRangeException(nameof(value), value, "The page size must be 0 or a power of two from 2 to 2^30.");
    } = CodeDirectoryBuilder.PageSize;

    /// <summary>Embeds the entitlements in code that is not an executable (--force-library-entitlements).</summary>
    internal bool ForceLibraryEntitlements { get; init; }

    internal LaunchConstraint? LaunchConstraintSelf { get; init; }
    internal LaunchConstraint? LaunchConstraintParent { get; init; }
    internal LaunchConstraint? LaunchConstraintResponsible { get; init; }
    internal LaunchConstraint? LibraryConstraint { get; init; }

    /// <summary>The requirements codesign makes when it is given none. Ad hoc code gets an empty set: its designated requirement is implicitly its CDHash.</summary>
    internal static Requirements DefaultRequirements(string identifier, SignOptions signOptions) => signOptions.Certificate switch
    {
        null => Requirements.CreateEmpty(),
        {} certificate when certificate.IsAppleDeveloperCertificate() => Requirements.CreateAppleDevDefault(identifier, certificate),
        {} certificate => Requirements.CreateDefault(identifier, certificate, signOptions.AdditionalCertificates)
    };

    internal static ExecSegFlags GetExecSegFlags(Func<string, bool> isEnabled)
    {
        ExecSegFlags flags = ExecSegFlags.MainBinary;

        // FCS-005: ExecSeg permissions require the exact case-sensitive entitlement key with boolean true.
        if (isEnabled("get-task-allow"))
            flags |= ExecSegFlags.AllowUnsigned;

        if (isEnabled("run-unsigned-code"))
            flags |= ExecSegFlags.AllowUnsigned;

        if (isEnabled("com.apple.private.cs.debugger"))
            flags |= ExecSegFlags.Debugger;

        if (isEnabled("dynamic-codesigning"))
            flags |= ExecSegFlags.Jit;

        if (isEnabled("com.apple.private.skip-library-validation"))
            flags |= ExecSegFlags.SkipLibraryValidation;

        if (isEnabled("com.apple.private.amfi.can-load-cdhash"))
            flags |= ExecSegFlags.CanLoadCdHash;

        if (isEnabled("com.apple.private.amfi.can-execute-cdhash"))
            flags |= ExecSegFlags.CanExecuteCdHash;

        return flags;
    }

    private static CdFlags GetCodeDirectoryFlags(MachObjectSigningFlags flags)
    {
        if ((flags & ~AllFlags) != MachObjectSigningFlags.None)
            throw new ArgumentOutOfRangeException(nameof(flags), flags, "Unknown signing flags.");

        CdFlags result = CdFlags.None;
        if (flags.HasFlag(MachObjectSigningFlags.Host))
            result |= CdFlags.Valid; // kSecCodeSignatureHost

        if (flags.HasFlag(MachObjectSigningFlags.Hard))
            result |= CdFlags.Hard;

        if (flags.HasFlag(MachObjectSigningFlags.Kill))
            result |= CdFlags.Kill;

        if (flags.HasFlag(MachObjectSigningFlags.Expires))
            result |= CdFlags.CheckExpiration;

        if (flags.HasFlag(MachObjectSigningFlags.LibraryValidation))
            result |= CdFlags.RequireLibraryValidation;

        if (flags.HasFlag(MachObjectSigningFlags.HardenedRuntime))
            result |= CdFlags.Runtime;

        return result;
    }

    /// <summary>codesign's --runtime-version: one byte for each of the major, minor and patch numbers, and not 0.0.0.</summary>
    internal static uint EncodeRuntimeVersion(Version version)
    {
        int patch = Math.Max(version.Build, 0);
        if (version.Major > 255 || version.Minor > 255 || patch > 255 || version.Revision > 0 || (version is { Major: 0, Minor: 0 } && patch == 0))
            throw new ArgumentOutOfRangeException(nameof(version), version, "The runtime version must be from 0.0.1 to 255.255.255.");

        return (uint)((version.Major << 16) | (version.Minor << 8) | patch);
    }
}