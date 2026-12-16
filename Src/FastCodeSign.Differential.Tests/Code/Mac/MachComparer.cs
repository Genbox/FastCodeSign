using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Xml.Linq;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// Compares a file that codesign signed with the same file FastCodeSign signed. Everything must be equal byte for byte, except the signing time in the CMS,
/// and with it the signature value, which each side's own key must verify, and the differences in <see cref="MacKnownDifference" />, each in its exact form.
/// codesign writes the CMS in BER with indefinite lengths, so the CMS is compared by value.
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("macos")]
internal static class MachComparer
{
    private const string SigningTimeOid = "1.2.840.113549.1.9.5";
    private const string MessageDigestOid = "1.2.840.113549.1.9.4";
    private const string ContentTypeOid = "1.2.840.113549.1.9.3";
    private const string CdHashesPlistOid = "1.2.840.113635.100.9.1";
    private const string CdHashesOid = "1.2.840.113635.100.9.2";
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const uint EntitlementsSlot = 5;
    private const uint EntitlementsDerSlot = 7;
    private const uint RuntimeFlag = 0x10000;
    private const int CmsSizeEstimate = 18000;

    private static readonly byte[] DerNull = [0x05, 0x00];

    internal static List<string> Compare(byte[] input, byte[] codesign, byte[] ours, MachCase tc, ref MacKnownDifference observed)
    {
        List<string> diffs = [];
        MachLayout.Slice[] c;
        MachLayout.Slice[] o;

        try
        {
            c = MachLayout.Read(codesign);
            o = MachLayout.Read(ours);
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentOutOfRangeException or OverflowException)
        {
            diffs.Add($"The outputs could not be parsed: {ex.Message}");
            return diffs;
        }

        if (c.Length != o.Length)
        {
            diffs.Add($"slice count: codesign {c.Length}, FastCodeSign {o.Length}");
            return diffs;
        }

        if (MachLayout.IsFat(codesign) != MachLayout.IsFat(ours))
        {
            diffs.Add("one output is a universal file and the other is not");
            return diffs;
        }

        if (MachLayout.IsFat(codesign))
            CompareFat(diffs, input, codesign, ours, c, o, ref observed);
        else if (codesign.Length - c[0].Signature?.DataSize != ours.Length - o[0].Signature?.DataSize)
            diffs.Add($"file size: codesign {codesign.Length}, FastCodeSign {ours.Length}, which the signature space does not explain");

        for (int i = 0; i < c.Length; i++)
            CompareSlice(diffs, tc, c[i], o[i], codesign.AsSpan(c[i].Offset, c[i].Size), ours.AsSpan(o[i].Offset, o[i].Size), ref observed);

        return diffs;
    }

    private static void CompareFat(List<string> diffs, byte[] input, byte[] codesign, byte[] ours, MachLayout.Slice[] c, MachLayout.Slice[] o, ref MacKnownDifference observed)
    {
        MachLayout.FatEntry[] ce = MachLayout.ReadFat(codesign);
        MachLayout.FatEntry[] oe = MachLayout.ReadFat(ours);
        MachLayout.FatEntry[]? ie = MachLayout.IsFat(input) ? MachLayout.ReadFat(input) : null;

        if (MachLayout.FatHeaderSize(codesign) != MachLayout.FatHeaderSize(ours) || ReadUInt32BigEndian(codesign) != ReadUInt32BigEndian(ours))
            diffs.Add("the fat headers have different formats");

        bool layoutDiffers = false;

        for (int i = 0; i < ce.Length; i++)
        {
            if (ce[i].CpuType != oe[i].CpuType || ce[i].CpuSubType != oe[i].CpuSubType)
                diffs.Add($"fat entry {i}: codesign {MachLayout.CpuName(ce[i].CpuType, ce[i].CpuSubType)}, FastCodeSign {MachLayout.CpuName(oe[i].CpuType, oe[i].CpuSubType)}");

            if (ce[i].Size - c[i].Signature?.DataSize != oe[i].Size - o[i].Signature?.DataSize)
                diffs.Add($"fat entry {i} size: codesign {ce[i].Size}, FastCodeSign {oe[i].Size}, which the signature space does not explain");

            if (ce[i].Offset != oe[i].Offset || ce[i].Align != oe[i].Align)
                layoutDiffers = true;
        }

        if (layoutDiffers)
        {
            // codesign_allocate aligns every slice to 2^14; FastCodeSign keeps the alignment the input had
            bool known = ie != null && ie.Length == oe.Length
                         && ce.All(x => x.Align == 14) && oe.Select(x => x.Align).SequenceEqual(ie.Select(x => x.Align))
                         && IsPacked(ce) && IsPacked(oe)
                         && Tolerate(MacKnownDifference.FatSliceAlignment, ref observed);

            if (!known)
                diffs.Add($"fat layout: codesign [{string.Join(", ", ce.Select(x => $"{x.Offset} align 2^{x.Align}"))}], FastCodeSign [{string.Join(", ", oe.Select(x => $"{x.Offset} align 2^{x.Align}"))}]");
        }

        // Between the header and the first slice, and between slices, there is only padding
        CheckZeroGaps(diffs, "codesign", codesign, ce);
        CheckZeroGaps(diffs, "FastCodeSign", ours, oe);

        // Each slice starts at the first offset its alignment allows after the one before it
        static bool IsPacked(MachLayout.FatEntry[] entries)
        {
            long end = 1; // The fat header is at offset 0, so the first slice starts at its alignment
            foreach (MachLayout.FatEntry e in entries.OrderBy(x => x.Offset))
            {
                long alignment = 1L << (int)e.Align;
                if (e.Offset != (end + alignment - 1) / alignment * alignment)
                    return false;

                end = e.Offset + e.Size;
            }

            return true;
        }
    }

    private static void CheckZeroGaps(List<string> diffs, string side, byte[] data, MachLayout.FatEntry[] entries)
    {
        int position = MachLayout.FatHeaderSize(data);
        foreach (MachLayout.FatEntry e in entries.OrderBy(x => x.Offset))
        {
            if (data.AsSpan(position, (int)e.Offset - position).ContainsAnyExcept((byte)0))
                diffs.Add($"{side} has non-zero bytes between {position} and the slice at {e.Offset}");

            position = (int)(e.Offset + e.Size);
        }

        if (position != data.Length)
            diffs.Add($"{side} has {data.Length - position} bytes after the last slice");
    }

    private static void CompareSlice(List<string> diffs, MachCase tc, MachLayout.Slice c, MachLayout.Slice o, ReadOnlySpan<byte> cData, ReadOnlySpan<byte> oData, ref MacKnownDifference observed)
    {
        string name = c.Name;

        if (c.CpuType != o.CpuType || c.CpuSubType != o.CpuSubType || c.FileType != o.FileType)
            diffs.Add($"{name}: FastCodeSign's slice is {o.Name} of file type {o.FileType}, codesign's of file type {c.FileType}");

        if (c.Signature is not { } cs || o.Signature is not { } os)
        {
            diffs.Add($"{name} signature: codesign {(c.Signature == null ? "none" : "signed")}, FastCodeSign {(o.Signature == null ? "none" : "signed")}");
            return;
        }

        if (cs.CommandOffset != os.CommandOffset || cs.DataOffset != os.DataOffset)
        {
            diffs.Add($"{name} LC_CODE_SIGNATURE: codesign at {cs.CommandOffset} pointing to {cs.DataOffset}, FastCodeSign at {os.CommandOffset} pointing to {os.DataOffset}");
            return;
        }

        CheckSpace(diffs, name, cs, os, ref observed);
        CheckLinkEdit(diffs, $"{name} codesign", c, cData.Length);
        CheckLinkEdit(diffs, $"{name} FastCodeSign", o, oData.Length);

        // Everything before the signature is hashed into the CodeDirectory, so it must be equal, except the fields that hold the reserved space.
        // codesign's copy gets FastCodeSign's values in those fields; the pages they are in may then have other code slot hashes.
        byte[] patched = cData[..cs.DataOffset].ToArray();
        HashSet<int> patchedOffsets = [];
        Patch(patched, oData, cs.DataSizeField, 4, patchedOffsets);

        if (c.LinkEdit != null && o.LinkEdit != null && c.LinkEdit.CommandOffset == o.LinkEdit.CommandOffset)
        {
            (int vmSize, int fileSize, int width) = c.LinkEdit.SizeFields;
            Patch(patched, oData, vmSize, width, patchedOffsets);
            Patch(patched, oData, fileSize, width, patchedOffsets);
        }

        if (patchedOffsets.Count > 0 && cs.DataSize == os.DataSize)
            diffs.Add($"{name}: the __LINKEDIT sizes differ although the signature space is equal");

        CheckRegions(diffs, name, c, patched, oData[..os.DataOffset]);

        CheckBytes(diffs, $"{name} bytes after the signature", cData[(cs.DataOffset + cs.DataSize)..], oData[(os.DataOffset + os.DataSize)..]);
        CheckPadding(diffs, $"{name} FastCodeSign", oData.Slice(os.DataOffset, os.DataSize), os.SuperBlobLength);

        // Blobs: codesign leaves entitlements out of libraries
        string cSlots = string.Join(", ", cs.Blobs.Select(x => SlotName(x.Slot)));
        string oSlots = string.Join(", ", os.Blobs.Select(x => SlotName(x.Slot)));
        bool libraryEntitlements = false;

        if (cSlots != oSlots)
        {
            uint[] extra = [.. os.Blobs.Select(x => x.Slot).Except(cs.Blobs.Select(x => x.Slot))];
            libraryEntitlements = c.FileType != MachLayout.MhExecute && tc.Entitlements != null && cs.Blobs.All(x => os.Blobs.Any(y => y.Slot == x.Slot))
                                  && extra.Order().SequenceEqual([EntitlementsSlot, EntitlementsDerSlot])
                                  && Tolerate(MacKnownDifference.LibraryEntitlements, ref observed);

            if (!libraryEntitlements)
                diffs.Add($"{name} blobs: codesign [{cSlots}], FastCodeSign [{oSlots}]");
        }

        bool entitlementsFormat = false;
        foreach (MachLayout.Blob cb in cs.Blobs.Where(x => x.Magic != MachLayout.CodeDirectoryMagic && x.Slot != MachLayout.CmsSlot))
        {
            MachLayout.Blob? ob = os.Blobs.FirstOrDefault(x => x.Slot == cb.Slot);
            if (ob == null || cb.Data.AsSpan().SequenceEqual(ob.Data))
                continue;

            if (cb.Slot == EntitlementsSlot && IsSameEntitlements(tc, cb.Data, ob.Data) && Tolerate(MacKnownDifference.EntitlementsXmlFormat, ref observed))
                entitlementsFormat = true;
            else
                CheckBytes(diffs, $"{name} {SlotName(cb.Slot)}", cb.Data, ob.Data);
        }

        CodeDirectoryContext context = new CodeDirectoryContext(tc, c, cData, patchedOffsets, libraryEntitlements, entitlementsFormat);
        bool directoriesEqual = true;

        foreach (MachLayout.Blob cb in cs.Blobs.Where(x => x.Magic == MachLayout.CodeDirectoryMagic))
        {
            MachLayout.Blob? ob = os.Blobs.FirstOrDefault(x => x.Slot == cb.Slot);
            if (ob == null || cb.Data.AsSpan().SequenceEqual(ob.Data))
                continue;

            directoriesEqual = false;
            CompareCodeDirectory(diffs, $"{name} {SlotName(cb.Slot)}", cb.Data, ob.Data, context, ref observed);
        }

        MachLayout.Blob? cCms = cs.Blobs.FirstOrDefault(x => x.Slot == MachLayout.CmsSlot);
        MachLayout.Blob? oCms = os.Blobs.FirstOrDefault(x => x.Slot == MachLayout.CmsSlot);

        if (cCms == null || oCms == null)
            diffs.Add($"{name} CMS: codesign {(cCms == null ? "none" : "present")}, FastCodeSign {(oCms == null ? "none" : "present")}");
        else
            CompareCms(diffs, $"{name} CMS", tc, Unwrap(cCms.Data), Unwrap(oCms.Data), cs.Blobs, os.Blobs, directoriesEqual, ref observed);
    }

    /// <summary>Checks the space each signer reserved for the SuperBlob against codesign's rule, and FastCodeSign's known variant of it.</summary>
    private static void CheckSpace(List<string> diffs, string name, MachLayout.Signature cs, MachLayout.Signature os, ref MacKnownDifference observed)
    {
        int cExpected = Space(cs, true);
        if (cs.DataSize != cExpected)
            diffs.Add($"{name} codesign reserved {cs.DataSize} bytes for the signature, not {cExpected} as its rule gives; the harness's rule is wrong");

        if (os.DataSize == Space(os, true))
            return;

        if (os.DataSize == Space(os, false) && Tolerate(MacKnownDifference.SignatureSpaceEstimate, ref observed))
            return;

        diffs.Add($"{name} FastCodeSign reserved {os.DataSize} bytes for the signature, not {Space(os, true)} as codesign's rule gives");
    }

    /// <summary>
    /// The SuperBlob header, an index entry per blob, the blobs other than the CMS, the CMS blob header and 18,000 bytes for the CMS, aligned to 16 bytes.
    /// codesign estimates a CodeDirectory of version 0x20500 or later without the 8 bytes of its runtime fields, so they are not counted.
    /// </summary>
    private static int Space(MachLayout.Signature signature, bool countCmsIndex)
    {
        int indexes = signature.Blobs.Length - (countCmsIndex ? 0 : 1);
        int blobs = signature.Blobs.Where(x => x.Slot != MachLayout.CmsSlot).Sum(x => x.Data.Length - (x.Magic == MachLayout.CodeDirectoryMagic && ReadUInt32BigEndian(x.Data.AsSpan(8)) >= 0x20500 ? 8 : 0));
        return (12 + (8 * indexes) + blobs + 8 + CmsSizeEstimate + 15) & ~15;
    }

    /// <summary>__LINKEDIT must end where the signature space ends, which is the end of the slice.</summary>
    private static void CheckLinkEdit(List<string> diffs, string name, MachLayout.Slice slice, int sliceLength)
    {
        if (slice.LinkEdit == null || slice.Signature == null)
            return;

        ulong end = slice.LinkEdit.FileOffset + slice.LinkEdit.FileSize;
        if (end != (ulong)(slice.Signature.DataOffset + slice.Signature.DataSize) || end != (ulong)sliceLength)
            diffs.Add($"{name} __LINKEDIT ends at {end}, the signature space at {slice.Signature.DataOffset + slice.Signature.DataSize} and the slice at {sliceLength}");
    }

    private static void Patch(byte[] target, ReadOnlySpan<byte> source, int offset, int width, HashSet<int> patched)
    {
        if (target.AsSpan(offset, width).SequenceEqual(source.Slice(offset, width)))
            return;

        source.Slice(offset, width).CopyTo(target.AsSpan(offset));
        patched.Add(offset);
    }

    /// <summary>Compares the signed part of the slice and names the load command a difference falls in.</summary>
    private static void CheckRegions(List<string> diffs, string name, MachLayout.Slice layout, ReadOnlySpan<byte> c, ReadOnlySpan<byte> o)
    {
        if (c.SequenceEqual(o))
            return;

        List<string> places = [];
        int length = Math.Min(c.Length, o.Length);

        for (int i = 0; i < length && places.Count < 6; i++)
        {
            if (c[i] == o[i])
                continue;

            int start = i;
            while (i < length && c[i] != o[i])
                i++;

            places.Add($"{Where(layout, start)} at {start}: codesign {Convert.ToHexString(c.Slice(start, Math.Min(i - start, 32)))}, FastCodeSign {Convert.ToHexString(o.Slice(start, Math.Min(i - start, 32)))}");
        }

        if (c.Length != o.Length)
            places.Add($"lengths {c.Length} and {o.Length}");

        diffs.Add($"{name} signed bytes differ: {string.Join("; ", places)}");
    }

    private static string Where(MachLayout.Slice layout, int offset)
    {
        if (layout.Signature != null && offset >= layout.Signature.CommandOffset && offset < layout.Signature.CommandOffset + 16)
            return "LC_CODE_SIGNATURE";

        if (layout.LinkEdit != null && offset >= layout.LinkEdit.CommandOffset && offset < layout.LinkEdit.CommandOffset + 72)
            return "__LINKEDIT segment command";

        if (offset < 32)
            return "Mach header";

        return offset < layout.CommandsEnd ? "load commands" : "content";
    }

    private static void CheckPadding(List<string> diffs, string name, ReadOnlySpan<byte> space, int superBlobLength)
    {
        if (superBlobLength > space.Length)
            diffs.Add($"{name} SuperBlob is {superBlobLength} bytes, longer than its space of {space.Length}");
        else if (space[superBlobLength..].ContainsAnyExcept((byte)0))
            diffs.Add($"{name} signature space is not zero after the SuperBlob");
    }

    /// <summary>
    /// The entitlements XML differs only in format when codesign's blob is the file the harness gave it, FastCodeSign's is a property list with the same keys,
    /// each set to true, and the DER entitlements are equal (checked as a blob of its own).
    /// </summary>
    private static bool IsSameEntitlements(MachCase tc, byte[] codesign, byte[] ours)
    {
        if (tc.Entitlements == null || !codesign.AsSpan(8).SequenceEqual(System.Text.Encoding.UTF8.GetBytes(MacSigners.EntitlementsPlist(tc.Entitlements))))
            return false;

        try
        {
            XElement dict = XDocument.Parse(System.Text.Encoding.UTF8.GetString(ours, 8, ours.Length - 8)).Root?.Element("dict") ?? throw new InvalidDataException("No dict.");
            XElement[] items = [.. dict.Elements()];
            string[] keys = [.. items.Where((_, i) => i % 2 == 0).Select(x => x.Name.LocalName == "key" ? x.Value : "")];
            bool allTrue = items.Where((_, i) => i % 2 == 1).All(x => x.Name.LocalName == "true" && !x.HasElements);
            return allTrue && keys.SequenceEqual(tc.Entitlements);
        }
        catch (System.Xml.XmlException)
        {
            return false;
        }
    }

    private sealed record CodeDirectoryContext(MachCase Case, MachLayout.Slice Slice, byte[] CodesignSlice, HashSet<int> PatchedOffsets, bool LibraryEntitlements, bool EntitlementsFormat)
    {
        internal CodeDirectoryContext(MachCase tc, MachLayout.Slice slice, ReadOnlySpan<byte> codesignSlice, HashSet<int> patched, bool libraryEntitlements, bool entitlementsFormat)
            : this(tc, slice, codesignSlice.ToArray(), patched, libraryEntitlements, entitlementsFormat) { }
    }

    private static void CompareCodeDirectory(List<string> diffs, string name, byte[] c, byte[] o, CodeDirectoryContext ctx, ref MacKnownDifference observed)
    {
        CodeDirectory cd = CodeDirectory.Read(c);
        CodeDirectory od = CodeDirectory.Read(o);
        List<string> fields = [];

        // codesign writes version 0x20500 with the runtime field for the hardened runtime; the fields after the version-0x20400 ones shift the rest by 8 bytes
        bool runtimeVersion = cd.Version == 0x20500 && od.Version == 0x20400 && ctx.Case.Runtime && (cd.Flags & RuntimeFlag) != 0 && cd.Get("runtime") is not "0x0"
                              && Tolerate(MacKnownDifference.RuntimeVersion, ref observed);
        int versionShift = runtimeVersion ? 8 : 0;

        // codesign has no entitlement slots in a library: only Info and Requirements
        int specialShift = ctx.LibraryEntitlements && cd.SpecialSlots.Length == 2 && od.SpecialSlots.Length == 7 ? (cd.SpecialSlots.Length - od.SpecialSlots.Length) * cd.HashSize : 0;

        foreach (string field in cd.Fields.Select(x => x.Name).Union(od.Fields.Select(x => x.Name)))
        {
            object? cv = cd.Get(field);
            object? ov = od.Get(field);

            bool known = field switch
            {
                "version" or "runtime" or "preEncryptOffset" => runtimeVersion,
                "length" or "hashOffset" => cv is uint cl && ov is uint ol && cl == ol + versionShift + specialShift,
                "identOffset" => cv is uint ci && ov is uint oi && ci == oi + versionShift,
                "teamOffset" => cv is uint ct && ov is uint ot && ((ct == 0 && ot == 0) || ct == ot + versionShift),
                "nSpecialSlots" => specialShift != 0,
                _ => false
            };

            if (!Equals(cv, ov) && !known)
                fields.Add($"{field} codesign {cv ?? "(absent)"}, FastCodeSign {ov ?? "(absent)"}");
        }

        if (cd.Identifier != od.Identifier)
            fields.Add($"identifier codesign \"{cd.Identifier}\", FastCodeSign \"{od.Identifier}\"");

        if (cd.TeamId != od.TeamId)
            fields.Add($"team id codesign \"{cd.TeamId}\", FastCodeSign \"{od.TeamId}\"");

        for (int slot = 1; slot <= Math.Max(cd.SpecialSlots.Length, od.SpecialSlots.Length); slot++)
        {
            byte[]? ch = slot <= cd.SpecialSlots.Length ? cd.SpecialSlots[slot - 1] : null;
            byte[]? oh = slot <= od.SpecialSlots.Length ? od.SpecialSlots[slot - 1] : null;
            if (ch.AsSpan().SequenceEqual(oh))
                continue;

            bool known = slot switch
            {
                1 => IsEmbeddedInfoPlist(ch, oh, cd, ctx) && Tolerate(MacKnownDifference.EmbeddedInfoPlist, ref observed),
                (int)EntitlementsSlot => ctx.EntitlementsFormat && ch != null && oh != null,
                _ => false
            };

            // The library's entitlement slots, and the empty slots below them, which codesign does not have
            known |= ch == null && specialShift != 0 && slot > 2;

            if (!known)
                fields.Add($"special slot {slot} ({SpecialSlotName(slot)}) codesign {Hex(ch)}, FastCodeSign {Hex(oh)}");
        }

        List<int> pages = [];
        int pageSize = 1 << cd.PageSizeLog2;
        HashSet<int> patchedPages = [.. ctx.PatchedOffsets.Select(x => x / pageSize)];

        for (int i = 0; i < Math.Max(cd.CodeSlots.Length, od.CodeSlots.Length); i++)
        {
            bool equal = i < cd.CodeSlots.Length && i < od.CodeSlots.Length && cd.CodeSlots[i].AsSpan().SequenceEqual(od.CodeSlots[i]);
            if (!equal && !patchedPages.Contains(i))
                pages.Add(i);
        }

        if (pages.Count > 0)
            fields.Add($"code slots {string.Join(", ", pages.Take(10))}{(pages.Count > 10 ? $" and {pages.Count - 10} more" : "")} differ");

        if (fields.Count > 0)
            diffs.Add($"{name}: {string.Join("; ", fields)}");
    }

    /// <summary>codesign hashes the __TEXT,__info_plist section into special slot 1, where FastCodeSign has zeros.</summary>
    private static bool IsEmbeddedInfoPlist(byte[]? codesign, byte[]? ours, CodeDirectory cd, CodeDirectoryContext ctx)
    {
        if (codesign == null || ours == null || ours.AsSpan().ContainsAnyExcept((byte)0) || ctx.Slice.InfoPlist is not { } section)
            return false;

        byte[] content = ctx.CodesignSlice.AsSpan(section.Offset, section.Size).ToArray();
        byte[] hash = cd.HashType switch
        {
            1 => CryptographicOperations.HashData(HashAlgorithmName.SHA1, content),
            2 or 3 => CryptographicOperations.HashData(HashAlgorithmName.SHA256, content),
            4 => CryptographicOperations.HashData(HashAlgorithmName.SHA384, content),
            _ => []
        };

        return hash.Length >= cd.HashSize && codesign.AsSpan().SequenceEqual(hash.AsSpan(0, cd.HashSize));
    }

    private static void CompareCms(List<string> diffs, string name, MachCase tc, byte[] c, byte[] o, MachLayout.Blob[] cBlobs, MachLayout.Blob[] oBlobs, bool directoriesEqual, ref MacKnownDifference observed)
    {
        CmsComparer.SignedData cd;
        CmsComparer.SignedData od;

        try
        {
            cd = CmsComparer.SignedData.Read(ToDefiniteLengths(c));
            od = CmsComparer.SignedData.Read(o);
        }
        catch (Exception ex) when (ex is AsnContentException or InvalidDataException or IndexOutOfRangeException or OverflowException)
        {
            diffs.Add($"{name} could not be parsed: {ex.Message}");
            return;
        }

        if (cd.OuterContentType != od.OuterContentType || cd.Version != od.Version)
            diffs.Add($"{name} version: codesign {cd.Version}, FastCodeSign {od.Version}");

        if (cd.DigestAlgorithms.Length != od.DigestAlgorithms.Length)
            diffs.Add($"{name} digestAlgorithms: codesign [{string.Join(", ", cd.DigestAlgorithms.Select(Describe))}], FastCodeSign [{string.Join(", ", od.DigestAlgorithms.Select(Describe))}]");
        else
        {
            for (int i = 0; i < cd.DigestAlgorithms.Length; i++)
                CompareDigest(diffs, $"{name} digestAlgorithms[{i}]", tc, cd.DigestAlgorithms[i], od.DigestAlgorithms[i], ref observed);
        }

        if (cd.ContentType != od.ContentType || cd.Content.Length != 0 || od.Content.Length != 0)
            diffs.Add($"{name} content: codesign {cd.ContentType} with {cd.Content.Length} bytes, FastCodeSign {od.ContentType} with {od.Content.Length} bytes; both must be detached data");

        CheckBytes(diffs, $"{name} certificates", cd.Certificates, od.Certificates);
        CheckBytes(diffs, $"{name} CRLs", cd.Crls, od.Crls);

        if (cd.Signers.Length != 1 || od.Signers.Length != 1)
        {
            diffs.Add($"{name} signers: codesign {cd.Signers.Length}, FastCodeSign {od.Signers.Length}");
            return;
        }

        CmsComparer.SignerInfoData cs = cd.Signers[0];
        CmsComparer.SignerInfoData os = od.Signers[0];

        if (cs.Version != os.Version)
            diffs.Add($"{name} signer version: codesign {cs.Version}, FastCodeSign {os.Version}");

        CheckBytes(diffs, $"{name} signer identifier", cs.SignerIdentifier, os.SignerIdentifier);
        CompareDigest(diffs, $"{name} signer digest algorithm", tc, cs.DigestAlgorithm, os.DigestAlgorithm, ref observed);
        CompareSignatureAlgorithm(diffs, name, tc, cs, os, ref observed);

        // DER orders the attributes by their encoding, which depends on the digest length, so the order is compared through the digest
        string cAttrs = string.Join(", ", cs.SignedAttributes.Select(x => x.Oid).Order(StringComparer.Ordinal));
        string oAttrs = string.Join(", ", os.SignedAttributes.Select(x => x.Oid).Order(StringComparer.Ordinal));
        if (cAttrs != oAttrs)
            diffs.Add($"{name} signed attributes: codesign [{cAttrs}], FastCodeSign [{oAttrs}]");

        foreach (CmsComparer.Attribute ca in cs.SignedAttributes)
        {
            CmsComparer.Attribute? oa = os.SignedAttributes.FirstOrDefault(x => x.Oid == ca.Oid);
            if (oa == null || ca.Oid is SigningTimeOid or MessageDigestOid)
                continue;

            // The CDHash attributes follow from the CodeDirectories, whose differences are compared above
            if (ca.Oid is CdHashesPlistOid or CdHashesOid && !directoriesEqual)
                continue;

            CheckBytes(diffs, $"{name} attribute {AttributeName(ca.Oid)}", ca.Values, oa.Values);
        }

        if ((cs.UnsignedAttributes == null) != (os.UnsignedAttributes == null))
            diffs.Add($"{name} unsigned attributes: codesign {(cs.UnsignedAttributes == null ? "none" : "some")}, FastCodeSign {(os.UnsignedAttributes == null ? "none" : "some")}");

        CheckSelf(diffs, $"{name} codesign", c, cBlobs);
        CheckSelf(diffs, $"{name} FastCodeSign", o, oBlobs);
    }

    /// <summary>codesign writes NULL parameters and always uses SHA-256; FastCodeSign omits the parameters and uses the CodeDirectory digest.</summary>
    private static void CompareDigest(List<string> diffs, string name, MachCase tc, CmsComparer.AlgorithmId c, CmsComparer.AlgorithmId o, ref MacKnownDifference observed)
    {
        bool parametersKnown = c.Parameters != null && c.Parameters.AsSpan().SequenceEqual(DerNull) && o.Parameters == null && Tolerate(MacKnownDifference.AbsentDigestParameters, ref observed);
        bool parametersEqual = c.Parameters.AsSpan().SequenceEqual(o.Parameters) && (c.Parameters == null) == (o.Parameters == null);

        bool oidKnown = c.Oid == Sha256Oid && o.Oid == DigestOid(tc.Hash) && tc.Hash != HashAlgorithmName.SHA256 && Tolerate(MacKnownDifference.CmsDigestAlgorithm, ref observed);

        if ((!parametersEqual && !parametersKnown) || (c.Oid != o.Oid && !oidKnown))
            diffs.Add($"{name}: codesign {Describe(c)}, FastCodeSign {Describe(o)}");
    }

    private static void CompareSignatureAlgorithm(List<string> diffs, string name, MachCase tc, CmsComparer.SignerInfoData cs, CmsComparer.SignerInfoData os, ref MacKnownDifference observed)
    {
        CmsComparer.AlgorithmId c = cs.SignatureAlgorithm;
        CmsComparer.AlgorithmId o = os.SignatureAlgorithm;

        if (Describe(c) == Describe(o))
            return;

        bool rsa = SigningKeys.IsDeterministic(tc.Key);
        bool known;

        if (rsa)
        {
            // codesign: sha256WithRSAEncryption with NULL; FastCodeSign: rsaEncryption without parameters
            known = c.Oid == "1.2.840.113549.1.1.11" && c.Parameters.AsSpan().SequenceEqual(DerNull) && o.Oid == RsaEncryptionOid && o.Parameters == null
                    && Tolerate(MacKnownDifference.RsaSignatureAlgorithm, ref observed);
        }
        else
        {
            // codesign: ecdsa-with-SHA256; FastCodeSign: ecdsa-with-SHA* of the CodeDirectory digest, both without parameters
            known = c.Oid == "1.2.840.10045.4.3.2" && c.Parameters == null && o.Parameters == null && o.Oid == EcdsaOid(tc.Hash) && tc.Hash != HashAlgorithmName.SHA256
                    && Tolerate(MacKnownDifference.CmsDigestAlgorithm, ref observed);
        }

        if (!known)
            diffs.Add($"{name} signature algorithm: codesign {Describe(c)}, FastCodeSign {Describe(o)}");
    }

    /// <summary>The CMS signs the first CodeDirectory as detached content: the messageDigest must be its digest, and the signature must verify.</summary>
    private static void CheckSelf(List<string> diffs, string name, byte[] cms, MachLayout.Blob[] blobs)
    {
        MachLayout.Blob? directory = blobs.FirstOrDefault(x => x.Slot == 0);
        if (directory == null)
        {
            diffs.Add($"{name}: there is no CodeDirectory in slot 0");
            return;
        }

        try
        {
            SignedCms signed = new SignedCms(new ContentInfo(directory.Data), true);
            signed.Decode(cms);
            signed.CheckSignature(true);
        }
        catch (CryptographicException ex)
        {
            diffs.Add($"{name} signature does not verify over the CodeDirectory: {ex.Message}");
        }
    }

    private static bool Tolerate(MacKnownDifference difference, ref MacKnownDifference observed)
    {
        observed |= difference;
        return MacKnownDifferences.IsTolerated(difference);
    }

    private static string DigestOid(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => "1.3.14.3.2.26",
        "SHA256" => Sha256Oid,
        "SHA384" => "2.16.840.1.101.3.4.2.2",
        _ => throw new NotSupportedException(hash.Name)
    };

    private static string EcdsaOid(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => "1.2.840.10045.4.1",
        "SHA256" => "1.2.840.10045.4.3.2",
        "SHA384" => "1.2.840.10045.4.3.3",
        _ => throw new NotSupportedException(hash.Name)
    };

    private static byte[] Unwrap(byte[] blob) => blob[8..]; // BlobWrapper { magic, length } around the CMS

    /// <summary>
    /// Rewrites BER with indefinite lengths, which codesign writes, as definite minimal lengths, keeping every tag, value and element order,
    /// so the CMS of both sides can be read and compared value by value.
    /// </summary>
    internal static byte[] ToDefiniteLengths(ReadOnlySpan<byte> ber)
    {
        using MemoryStream output = new MemoryStream();

        while (!ber.IsEmpty)
            ber = ber[WriteElement(ber, output)..];

        return output.ToArray();
    }

    private static int WriteElement(ReadOnlySpan<byte> data, MemoryStream output)
    {
        Asn1Tag.Decode(data, out int tagLength);
        bool constructed = (data[0] & 0x20) != 0;
        int position = tagLength;
        byte first = data[position++];
        int? length = null;

        if (first < 0x80)
            length = first;
        else if (first > 0x80)
        {
            int count = first & 0x7F;
            int value = 0;
            for (int i = 0; i < count; i++)
                value = checked((value << 8) | data[position++]);

            length = value;
        }

        byte[] content;

        if (!constructed)
        {
            if (length == null)
                throw new InvalidDataException("A primitive element has an indefinite length.");

            content = data.Slice(position, length.Value).ToArray();
            position += length.Value;
        }
        else
        {
            using MemoryStream inner = new MemoryStream();

            if (length is int definite)
            {
                ReadOnlySpan<byte> children = data.Slice(position, definite);
                while (!children.IsEmpty)
                    children = children[WriteElement(children, inner)..];

                position += definite;
            }
            else
            {
                // Children until the end-of-contents octets 00 00
                while (data[position] != 0 || data[position + 1] != 0)
                    position += WriteElement(data[position..], inner);

                position += 2;
            }

            content = inner.ToArray();
        }

        output.Write(data[..tagLength]);
        WriteLength(output, content.Length);
        output.Write(content);
        return position;
    }

    private static void WriteLength(MemoryStream output, int length)
    {
        if (length < 0x80)
        {
            output.WriteByte((byte)length);
            return;
        }

        int bytes = 1;
        while (bytes < 4 && length >> (8 * bytes) != 0)
            bytes++;

        output.WriteByte((byte)(0x80 | bytes));
        for (int i = bytes - 1; i >= 0; i--)
            output.WriteByte((byte)(length >> (8 * i)));
    }

    private static void CheckBytes(List<string> diffs, string name, ReadOnlySpan<byte> c, ReadOnlySpan<byte> o)
    {
        if (!c.SequenceEqual(o))
            diffs.Add($"{name}: codesign {Hex(c)}, FastCodeSign {Hex(o)}");
    }

    private static void CheckBytes(List<string> diffs, string name, byte[]? c, byte[]? o)
    {
        if (c == null && o == null)
            return;

        if (c == null || o == null)
            diffs.Add($"{name}: codesign {Hex(c)}, FastCodeSign {Hex(o)}");
        else
            CheckBytes(diffs, name, c.AsSpan(), o.AsSpan());
    }

    private static string Describe(CmsComparer.AlgorithmId id) => id.Parameters == null ? id.Oid : $"{id.Oid} with parameters {Convert.ToHexString(id.Parameters)}";

    private static string Hex(ReadOnlySpan<byte> data) => data.Length > 96 ? $"{Convert.ToHexString(data[..96])}... ({data.Length} bytes)" : Convert.ToHexString(data);

    private static string Hex(byte[]? data) => data == null ? "(absent)" : Hex(data.AsSpan());

    internal static string SlotName(uint slot) => slot switch
    {
        0 => "CodeDirectory",
        1 => "Info",
        2 => "Requirements",
        3 => "Resources",
        4 => "Application",
        5 => "Entitlements",
        7 => "EntitlementsDer",
        MachLayout.CmsSlot => "CMS",
        >= 0x1000 and < 0x1005 => $"AlternateCodeDirectory{slot - 0x1000}",
        _ => $"slot {slot:X}"
    };

    private static string SpecialSlotName(int slot) => slot switch
    {
        1 => "Info.plist",
        2 => "Requirements",
        3 => "CodeResources",
        4 => "Application",
        5 => "Entitlements",
        6 => "RepSpecific",
        7 => "EntitlementsDer",
        _ => "unknown"
    };

    private static string AttributeName(string oid) => oid switch
    {
        ContentTypeOid => "contentType",
        CdHashesPlistOid => "CDHashes plist",
        CdHashesOid => "CDHashes2",
        _ => oid
    };

    /// <summary>The fields of a CodeDirectory, by the version that adds each one (cs_blobs.h).</summary>
    private sealed record CodeDirectory((string Name, object Value)[] Fields, string Identifier, string? TeamId, byte[][] SpecialSlots, byte[][] CodeSlots, uint Version, uint Flags, byte HashSize, byte HashType, byte PageSizeLog2)
    {
        internal object? Get(string name) => Fields.Where(x => x.Name == name).Select(x => x.Value).FirstOrDefault();

        internal static CodeDirectory Read(byte[] data)
        {
            ReadOnlySpan<byte> d = data;
            uint version = ReadUInt32BigEndian(d[8..]);
            uint flags = ReadUInt32BigEndian(d[12..]);
            uint hashOffset = ReadUInt32BigEndian(d[16..]);
            uint identOffset = ReadUInt32BigEndian(d[20..]);
            uint nSpecial = ReadUInt32BigEndian(d[24..]);
            uint nCode = ReadUInt32BigEndian(d[28..]);
            byte hashSize = d[36];

            List<(string, object)> fields =
            [
                ("length", ReadUInt32BigEndian(d[4..])),
                ("version", $"0x{version:X}"),
                ("flags", $"0x{flags:X}"),
                ("hashOffset", hashOffset),
                ("identOffset", identOffset),
                ("nSpecialSlots", nSpecial),
                ("nCodeSlots", nCode),
                ("codeLimit", ReadUInt32BigEndian(d[32..])),
                ("hashSize", hashSize),
                ("hashType", d[37]),
                ("platform", d[38]),
                ("pageSize", d[39]),
                ("spare2", ReadUInt32BigEndian(d[40..]))
            ];

            uint teamOffset = version >= 0x20200 ? ReadUInt32BigEndian(d[48..]) : 0;
            if (version >= 0x20100) fields.Add(("scatterOffset", ReadUInt32BigEndian(d[44..])));
            if (version >= 0x20200) fields.Add(("teamOffset", teamOffset));
            if (version >= 0x20300) fields.AddRange([("spare3", ReadUInt32BigEndian(d[52..])), ("codeLimit64", ReadUInt64BigEndian(d[56..]))]);
            if (version >= 0x20400) fields.AddRange([("execSegBase", ReadUInt64BigEndian(d[64..])), ("execSegLimit", ReadUInt64BigEndian(d[72..])), ("execSegFlags", $"0x{ReadUInt64BigEndian(d[80..]):X}")]);
            if (version >= 0x20500) fields.AddRange([("runtime", $"0x{ReadUInt32BigEndian(d[88..]):X}"), ("preEncryptOffset", ReadUInt32BigEndian(d[92..]))]);

            string identifier = ReadString(d, identOffset);
            string? teamId = teamOffset == 0 ? null : ReadString(d, teamOffset);

            byte[][] special = new byte[nSpecial][];
            for (int i = 1; i <= nSpecial; i++)
                special[i - 1] = d.Slice((int)hashOffset - (i * hashSize), hashSize).ToArray();

            byte[][] code = new byte[nCode][];
            for (int i = 0; i < nCode; i++)
                code[i] = d.Slice((int)hashOffset + (i * hashSize), hashSize).ToArray();

            return new CodeDirectory([.. fields], identifier, teamId, special, code, version, flags, hashSize, d[37], d[39]);
        }

        private static string ReadString(ReadOnlySpan<byte> d, uint offset)
        {
            ReadOnlySpan<byte> s = d[(int)offset..];
            return System.Text.Encoding.UTF8.GetString(s[..s.IndexOf((byte)0)]);
        }
    }
}
