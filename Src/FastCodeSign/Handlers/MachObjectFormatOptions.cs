using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Handlers;

public class MachObjectFormatOptions : IFormatOptions
{
    /// <summary>
    /// The identifier to use. By default, macOS codesign uses the filename of the file.
    /// </summary>
    public required string Identifier { get; init; }

    /// <summary>
    /// The requirements to embed into the signature. Set to null to use macOS defaults.
    /// </summary>
    public Requirements? Requirements { get; set; }

    /// <summary>
    /// The entitlements to embed into the signature.
    /// </summary>
    public Entitlements? Entitlements { get; set; }

    /// <summary>
    /// The resource seal to embed into the signature.
    /// </summary>
    [SuppressMessage("Usage", "CA2227:Collection properties should be read only", Justification = "Null selects the default; the option must be replaceable as a whole.")]
    [SuppressMessage("Design", "MA0016:Prefer using collection abstraction instead of implementation", Justification = "The plist serializer and the rules evaluation handle nested values only as Dictionary<string, object>.")]
    public Dictionary<string, object>? ResourcesPropertyList { get; set; }

    /// <summary>
    /// The property list to embed into the signature.
    /// </summary>
    [SuppressMessage("Usage", "CA2227:Collection properties should be read only", Justification = "Null selects the default; the option must be replaceable as a whole.")]
    [SuppressMessage("Design", "MA0016:Prefer using collection abstraction instead of implementation", Justification = "The plist serializer and the rules evaluation handle nested values only as Dictionary<string, object>.")]
    public Dictionary<string, object>? InfoPropertyList { get; set; }

    /// <summary>
    /// An optional team id.
    /// </summary>
    public string? TeamId { get; set; }

    /// <summary>
    /// Controls macOS code-signing behavior.
    /// </summary>
    public MachObjectSigningFlags SigningFlags { get; set; }

    /// <summary>
    /// The hardened runtime version, as codesign --runtime-version takes it: from 0.0.1 to 255.255.255. It is written only with <see cref="MachObjectSigningFlags.HardenedRuntime" />.
    /// Unset, the SDK version of each Mach-O file is used.
    /// </summary>
    public Version? RuntimeVersion { get; set; }
}