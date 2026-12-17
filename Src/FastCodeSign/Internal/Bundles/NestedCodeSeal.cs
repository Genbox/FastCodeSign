using System.Globalization;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;
using static Genbox.FastCodeSign.Internal.MachObject.MachBinaryPrimitives;

namespace Genbox.FastCodeSign.Internal.Bundles;

/// <summary>How a bundle seal (CodeResources files2) names nested code: the CDHash of its host slice and the text of its designated requirement.</summary>
internal static class NestedCodeSeal
{
    /// <summary>
    /// The slices in the order codesign lists them (SecStaticCode::handleOtherArchitectures): the host slice first, then the others by CPU type and subtype,
    /// compared as signed numbers, as Universal::Architectures holds them. The subtype keeps its capability bits, so arm64e (0x80000002) comes before arm64.
    /// </summary>
    internal static int[] SliceOrder(ReadOnlySpan<byte> file)
    {
        Models.MachObject[] slices = MachObjectHelper.GetMachObjects(file);
        if (slices.Length <= 1)
            return [0];

        int host = CodeIdentifier.HostSliceIndex(slices);
        return [host, .. Enumerable.Range(0, slices.Length).Where(x => x != host).OrderBy(x => (int)slices[x].CpuType).ThenBy(x => (int)Convert.ToUInt32(slices[x].CpuSubType, CultureInfo.InvariantCulture))];
    }

    /// <summary>
    /// The designated requirement of ad hoc code, which it has none of its own (SecStaticCode::defaultDesignatedAdhocRequirement): any of the CDHashes of every
    /// CodeDirectory of every slice, in <see cref="SliceOrder" />.
    /// </summary>
    internal static string AdHocRequirement(IEnumerable<byte[]> cdHashes) => cdHashes.Select(Expr.CdHash).Aggregate(Expr.Or).ToString();

    /// <summary>The CDHash of each CodeDirectory of a signed slice, in slot order, each cut to 20 bytes.</summary>
    internal static List<(HashAlgorithmName Algorithm, byte[] Hash)> CdHashes(MachOContext context, ReadOnlySpan<byte> slice)
    {
        List<(HashAlgorithmName Algorithm, byte[] Hash)> hashes = [];

        for (CsSlot slot = CsSlot.CodeDirectory; slot <= CsSlot.AlternateCodeDirectories + 4; slot = slot == CsSlot.CodeDirectory ? CsSlot.AlternateCodeDirectories : slot + 1)
        {
            if (!MachObjectFormatHandler.TryExtractSpecialSlot(context, slice, slot, out ReadOnlySpan<byte> directory))
                continue;

            if (directory.Length < 40 || (CsMagic)ReadUInt32BigEndian(directory) != CsMagic.CodeDirectory)
                throw new InvalidDataException($"The CodeDirectory in slot {slot} is invalid.");

            HashAlgorithmName algorithm = MachObjectFormatHandler.GetHashAlgorithmName(directory[37]);
            hashes.Add((algorithm, CryptographicOperations.HashData(algorithm, directory)[..20]));
        }

        return hashes;
    }

    /// <summary>
    /// Reads the seal entry of nested code that is signed already, as codesign without --deep seals it: it is taken as it is, unchecked, but it must be signed.
    /// </summary>
    internal static (byte[] CdHash, string Requirement) Read(string path)
    {
        using FileAllocation file = new FileAllocation(path);
        ReadOnlySpan<byte> data = file.GetReadOnlySpan();
        Models.MachObject[] objects = MachObjectHelper.GetMachObjects(data);

        List<byte[]> all = [];
        byte[]? hostCdHash = null;
        string? requirement = null;
        bool adHoc = false;

        foreach (int index in SliceOrder(data))
        {
            ReadOnlySpan<byte> slice = objects.Length == 0 ? data : objects[index].GetSpan(data);
            MachOContext context = MachOContext.Create(slice);

            if (!context.IsSigned)
                throw new InvalidOperationException($"The nested code '{path}' is not signed. Sign it first, or sign the nested code with the bundle.");

            List<(HashAlgorithmName Algorithm, byte[] Hash)> hashes = CdHashes(context, slice);
            all.AddRange(hashes.Select(x => x.Hash));

            if (hostCdHash != null)
                continue;

            hostCdHash = MachObjectFormatHandler.BestCdHash(hashes);
            adHoc = MachObjectFormatHandler.IsAdHoc(context, slice);
            requirement = ExplicitRequirement(context, slice);

            if (!adHoc && requirement == null)
                throw new NotSupportedException($"The nested code '{path}' has no designated requirement.");
        }

        return (hostCdHash!, requirement ?? AdHocRequirement(all));
    }

    /// <summary>The designated requirement the code was signed with, or null when it has none and its requirement is implicit.</summary>
    internal static string? ExplicitRequirement(MachOContext context, ReadOnlySpan<byte> slice)
        => MachObjectFormatHandler.TryExtractSpecialSlot(context, slice, CsSlot.Requirements, out ReadOnlySpan<byte> requirements) ? Requirements.TryGetDesignatedRequirementText(requirements) : null;
}