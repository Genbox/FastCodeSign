using System.Formats.Asn1;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;

namespace Genbox.FastCodeSign.MachObjects;

/// <summary>
/// A launch or library constraint (a lightweight code requirement), as codesign --launch-constraint-self, --launch-constraint-parent, --launch-constraint-responsible and
/// --library-constraint take it: a dictionary of facts such as team-identifier or signing-identifier, with operators such as $or and $in.
/// </summary>
public sealed class LaunchConstraint
{
    /// <summary>Creates a constraint from its requirements. Values can be bool, int, long, string, byte[], arrays of these and nested string-keyed dictionaries.</summary>
    public LaunchConstraint(IReadOnlyDictionary<string, object> requirements)
    {
        ArgumentNullException.ThrowIfNull(requirements);
        Requirements = requirements;
        Blob = Encode(requirements);
    }

    /// <summary>A constraint kept as it is from a signature (--preserve-metadata=launch-constraints), whose requirements are not read.</summary>
    private LaunchConstraint(byte[] blob)
    {
        Requirements = new Dictionary<string, object>(StringComparer.Ordinal);
        Blob = blob;
    }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    public IReadOnlyDictionary<string, object> Requirements { get; }

    /// <summary>The embedded blob: magic, length and the CoreEntitlements DER document.</summary>
    internal byte[] Blob { get; }

    internal static LaunchConstraint FromBlob(byte[] blob) => new LaunchConstraint(blob);

    /// <summary>Reads the constraint from an XML property list, the file codesign takes.</summary>
    public static LaunchConstraint FromPropertyList(ReadOnlySpan<byte> propertyList) => new LaunchConstraint(PListSerializer.Deserialize(propertyList));

    private static byte[] Encode(IReadOnlyDictionary<string, object> requirements)
    {
        // codesign wraps the requirements in the constraint category 0 (none), with compatibility version 1 and version 1
        Dictionary<string, object> wrapper = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["ccat"] = 0,
            ["comp"] = 1,
            ["reqs"] = requirements,
            ["vers"] = 1
        };

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        CoreEntitlementsEncoder.WriteDocument(writer, wrapper);
        byte[] der = writer.Encode();

        byte[] buffer = new byte[8 + der.Length];
        WriteUInt32BigEndian(buffer, (uint)CsMagic.EmbeddedLaunchConstraint);
        WriteUInt32BigEndian(buffer.AsSpan(4), (uint)buffer.Length);
        der.CopyTo(buffer.AsSpan(8));
        return buffer;
    }
}