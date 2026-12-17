namespace Genbox.FastCodeSign.MachObjects;

/// <summary>
/// What a new signature keeps from the signature it replaces, as codesign --preserve-metadata takes it. An option that is set explicitly takes precedence over the
/// value that is kept.
/// </summary>
[Flags]
public enum MachObjectPreserveMetadata
{
    None = 0,

    /// <summary>The identifier.</summary>
    Identifier = 1,

    /// <summary>The entitlements, the XML as it is, from which the DER entitlements and the exec segment flags are made again.</summary>
    Entitlements = 2,

    /// <summary>The requirements, as they are.</summary>
    Requirements = 4,

    /// <summary>The option flags (<see cref="MachObjectSigningFlags" />).</summary>
    Flags = 8,

    /// <summary>The hardened runtime and its version.</summary>
    Runtime = 16,

    /// <summary>The launch and library constraints, as they are.</summary>
    LaunchConstraints = 32
}
