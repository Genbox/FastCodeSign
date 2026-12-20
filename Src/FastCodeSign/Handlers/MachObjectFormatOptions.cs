using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Handlers;

public class MachObjectFormatOptions : IFormatOptions
{
    /// <summary>
    /// The identifier, as codesign -i takes it. Unset, it is derived as codesign derives it: the CFBundleIdentifier of the Info.plist embedded in __TEXT,__info_plist,
    /// or else the file name the provider was given, without its extension (libz.1.2.3.dylib becomes libz.1). <see cref="IdentifierPrefix" /> is put before a
    /// derived identifier without a dot, and ad hoc code whose identifier still has none gets "-" and a hash of its LC_UUID.
    /// </summary>
    public string? Identifier { get; init; }

    /// <summary>Put before a derived identifier that has no dot, as codesign --prefix does: "com.example." makes "tool" "com.example.tool".</summary>
    public string? IdentifierPrefix { get; set; }

    /// <summary>
    /// The requirements to embed into the signature. Set to null to use macOS defaults.
    /// </summary>
    public Requirements? Requirements { get; set; }

    /// <summary>
    /// The entitlements to embed into the signature.
    /// </summary>
    public Entitlements? Entitlements { get; set; }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    /// <summary>
    /// The resource seal to embed into the signature.
    /// </summary>
    [SuppressMessage("Usage", "CA2227:Collection properties should be read only", Justification = "Null selects the default; the option must be replaceable as a whole.")]
    [SuppressMessage("Design", "MA0016:Prefer using collection abstraction instead of implementation", Justification = "The plist serializer and the rules evaluation handle nested values only as Dictionary<string, object>.")]
    public Dictionary<string, object>? ResourcesPropertyList { get; set; }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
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

    /// <summary>The constraint on this code when it is launched, as codesign --launch-constraint-self takes it.</summary>
    public LaunchConstraint? LaunchConstraintSelf { get; set; }

    /// <summary>The constraint on the parent process of this code, as codesign --launch-constraint-parent takes it.</summary>
    public LaunchConstraint? LaunchConstraintParent { get; set; }

    /// <summary>The constraint on the process responsible for this code, as codesign --launch-constraint-responsible takes it.</summary>
    public LaunchConstraint? LaunchConstraintResponsible { get; set; }

    /// <summary>The constraint on the libraries this code loads, as codesign --library-constraint takes it.</summary>
    public LaunchConstraint? LibraryConstraint { get; set; }

    /// <summary>
    /// The size of the code pages that are hashed, as codesign --pagesize takes it: a power of two, or 0 for one hash of all of the code. codesign and FastCodeSign
    /// use 4096 by default.
    /// </summary>
    public int PageSize { get; set; } = 4096;

    /// <summary>Embeds the entitlements in libraries and other code that is not an executable, as codesign --force-library-entitlements does.</summary>
    public bool ForceLibraryEntitlements { get; set; }

    /// <summary>What to keep from the signature that is replaced, as codesign --preserve-metadata does. Options that are set explicitly take precedence.</summary>
    public MachObjectPreserveMetadata PreserveMetadata { get; set; }

    /// <summary>What was kept, for each slice, read before the old signature is removed.</summary>
    internal PreservedMetadata?[]? Preserved { get; private set; }

    internal MachObjectFormatOptions WithPreserved(PreservedMetadata?[] preserved)
    {
        MachObjectFormatOptions copy = (MachObjectFormatOptions)MemberwiseClone();
        copy.Preserved = preserved;
        return copy;
    }
}