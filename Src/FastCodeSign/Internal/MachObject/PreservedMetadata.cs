using System.Text;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;
using static Genbox.FastCodeSign.Internal.MachObject.MachBinaryPrimitives;

namespace Genbox.FastCodeSign.Internal.MachObject;

/// <summary>What codesign --preserve-metadata keeps from the signature of a slice, read before the signature is removed.</summary>
internal sealed record PreservedMetadata(string? Identifier, byte[]? EntitlementsXml, byte[]? Requirements, CdFlags? Flags, uint? RuntimeVersion, Dictionary<CsSlot, byte[]> Constraints)
{
    private static readonly CsSlot[] ConstraintSlots = [CsSlot.LaunchConstraintSelf, CsSlot.LaunchConstraintParent, CsSlot.LaunchConstraintResponsible, CsSlot.LibraryConstraint];

    // The flags codesign -o sets; the ad hoc and linker-signed flags describe the old signature, not the code
    private const CdFlags OptionFlags = CdFlags.Valid | CdFlags.Hard | CdFlags.Kill | CdFlags.CheckExpiration | CdFlags.RequireLibraryValidation | CdFlags.Runtime;

    internal static PreservedMetadata? Read(ReadOnlySpan<byte> slice, MachObjectPreserveMetadata what)
    {
        if (what == MachObjectPreserveMetadata.None)
            return null;

        MachOContext context = MachOContext.Create(slice);
        if (!context.IsSigned || !MachObjectFormatHandler.TryExtractSpecialSlot(context, slice, CsSlot.CodeDirectory, out ReadOnlySpan<byte> cd) || cd.Length < 44)
            return null;

        CdFlags flags = (CdFlags)ReadUInt32BigEndian(cd[12..]);
        uint version = ReadUInt32BigEndian(cd[8..]);

        string? identifier = null;
        if (what.HasFlag(MachObjectPreserveMetadata.Identifier))
        {
            int offset = checked((int)ReadUInt32BigEndian(cd[20..]));
            int end = offset < cd.Length ? cd[offset..].IndexOf((byte)0) : -1;
            if (end < 0)
                throw new InvalidDataException("The CodeDirectory identifier is invalid.");

            identifier = Encoding.UTF8.GetString(cd.Slice(offset, end));
        }

        Dictionary<CsSlot, byte[]> constraints = [];
        if (what.HasFlag(MachObjectPreserveMetadata.LaunchConstraints))
        {
            foreach (CsSlot slot in ConstraintSlots)
            {
                if (MachObjectFormatHandler.TryExtractSpecialSlot(context, slice, slot, out ReadOnlySpan<byte> blob))
                    constraints.Add(slot, blob.ToArray());
            }
        }

        // The runtime version is kept for code with the hardened runtime, from a CodeDirectory that has the field
        uint? runtimeVersion = null;
        if (what.HasFlag(MachObjectPreserveMetadata.Runtime) && flags.HasFlag(CdFlags.Runtime))
            runtimeVersion = version >= (uint)Supports.SupportsPreEncrypt && cd.Length >= 92 ? ReadUInt32BigEndian(cd[88..]) : 0;

        return new PreservedMetadata(
            identifier,
            what.HasFlag(MachObjectPreserveMetadata.Entitlements) ? Blob(context, slice, CsSlot.Entitlements) : null,
            what.HasFlag(MachObjectPreserveMetadata.Requirements) ? Blob(context, slice, CsSlot.Requirements) : null,
            what.HasFlag(MachObjectPreserveMetadata.Flags) ? flags & OptionFlags : null,
            runtimeVersion,
            constraints);
    }

    private static byte[]? Blob(MachOContext context, ReadOnlySpan<byte> slice, CsSlot slot) => MachObjectFormatHandler.TryExtractSpecialSlot(context, slice, slot, out ReadOnlySpan<byte> blob) ? blob.ToArray() : null;

    /// <summary>Puts what was kept in place of what was not given explicitly.</summary>
    internal MachSigningInputs Apply(MachSigningInputs inputs, bool entitlementsGiven, bool requirementsGiven, bool flagsGiven, bool runtimeVersionGiven)
    {
        if (!entitlementsGiven && EntitlementsXml != null)
        {
            Dictionary<string, object> values = PListSerializer.Deserialize(EntitlementsXml.AsSpan(8));
            inputs = inputs with
            {
                EntitlementsXml = EntitlementsXml,
                EntitlementsDer = Entitlements.EncodeDer(values),
                SegmentFlags = MachSigningInputs.GetExecSegFlags(key => values.TryGetValue(key, out object? value) && value is true)
            };
        }

        if (!requirementsGiven && Requirements != null)
            inputs = inputs with { RequirementBytes = Requirements };

        CdFlags adHoc = inputs.DirectoryFlags & CdFlags.Adhoc;

        if (!flagsGiven && Flags is CdFlags flags)
            inputs = inputs with { DirectoryFlags = flags | adHoc };

        if (RuntimeVersion is uint runtimeVersion)
        {
            if (!runtimeVersionGiven && runtimeVersion != 0)
                inputs = inputs with { RuntimeVersion = runtimeVersion };

            if (!flagsGiven)
                inputs = inputs with { DirectoryFlags = inputs.DirectoryFlags | CdFlags.Runtime };
        }

        return inputs with
        {
            LaunchConstraintSelf = inputs.LaunchConstraintSelf ?? Constraint(CsSlot.LaunchConstraintSelf),
            LaunchConstraintParent = inputs.LaunchConstraintParent ?? Constraint(CsSlot.LaunchConstraintParent),
            LaunchConstraintResponsible = inputs.LaunchConstraintResponsible ?? Constraint(CsSlot.LaunchConstraintResponsible),
            LibraryConstraint = inputs.LibraryConstraint ?? Constraint(CsSlot.LibraryConstraint)
        };
    }

    private LaunchConstraint? Constraint(CsSlot slot) => Constraints.TryGetValue(slot, out byte[]? blob) ? LaunchConstraint.FromBlob(blob) : null;
}
