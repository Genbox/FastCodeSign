using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.BundleHandlers;

public class AppBundleOptions : IBundleOptions
{
    /// <summary>
    /// The identifier, as codesign --deep -i takes it, which is given to the bundle and to all of its nested code. Unset, each gets its own: the bundle and nested
    /// bundles their CFBundleIdentifier, and nested Mach-O files their file name without its extension.
    /// </summary>
    public string? Identifier { get; set; }

    /// <summary>Put before a derived identifier that has no dot, as codesign --prefix does, in the bundle and in its nested code.</summary>
    public string? IdentifierPrefix { get; set; }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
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
    /// Controls macOS code-signing behavior for the bundle executable and nested code.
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

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    /// <summary>Embeds the entitlements in libraries and other code that is not an executable, as codesign --force-library-entitlements does.</summary>
    public bool ForceLibraryEntitlements { get; set; }

    /// <summary>
    /// Signs the nested code with the bundle, as codesign --deep does (the default). When false, nested code must be signed already and is sealed as it is, as
    /// codesign without --deep seals it.
    /// </summary>
    public bool SignNestedCode { get; set; } = true;

    /// <summary>What to keep from the signatures that are replaced, in the bundle executable and in nested code, as codesign --preserve-metadata does.</summary>
    public MachObjectPreserveMetadata PreserveMetadata { get; set; }
}