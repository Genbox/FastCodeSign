using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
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
    private const uint RequirementsSlot = 2;
    private const uint EntitlementsSlot = 5;
    private const int CmsSizeEstimate = 18000;

    private static readonly byte[] DerNull = [0x05, 0x00];

    internal static List<string> Compare(byte[] codesign, byte[] ours, MachCase tc, ref MacKnownDifference observed)
    {
        List<string> diffs = [];

        // The layout parser reads little-endian files only. A big-endian (PowerPC) output must equal codesign's up to the signature, and the signatures may differ only in
        // the CodeDirectory version.
        if (codesign is [0xFE, 0xED, 0xFA, 0xCE or 0xCF, ..])
        {
            int mismatch = codesign.AsSpan().CommonPrefixLength(ours);
            int signature = BigEndianSignatureOffset(codesign);

            if (mismatch >= signature && codesign.Length == ours.Length && CodeDirectoryVersion(codesign, signature) == 0x20100 && CodeDirectoryVersion(ours, signature) == 0x20400
                && Tolerate(MacKnownDifference.LegacyCodeDirectoryVersion, ref observed))
                return diffs;

            if (mismatch != codesign.Length || codesign.Length != ours.Length)
                diffs.Add($"The big-endian outputs differ from offset {mismatch} (codesign {codesign.Length} bytes, FastCodeSign {ours.Length}); the harness cannot parse them to say more");

            return diffs;
        }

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
            CompareFat(diffs, codesign, ours, c, o);
        else if (codesign.Length - c[0].Signature?.DataSize != ours.Length - o[0].Signature?.DataSize)
            diffs.Add($"file size: codesign {codesign.Length}, FastCodeSign {ours.Length}, which the signature space does not explain");

        for (int i = 0; i < c.Length; i++)
            CompareSlice(diffs, tc, c[i], o[i], codesign.AsSpan(c[i].Offset, c[i].Size), ours.AsSpan(o[i].Offset, o[i].Size), ref observed);

        return diffs;
    }

    /// <summary>The data offset of LC_CODE_SIGNATURE in a thin big-endian Mach-O file.</summary>
    private static int BigEndianSignatureOffset(byte[] data)
    {
        int offset = data[3] == 0xCF ? 32 : 28;
        uint count = ReadUInt32BigEndian(data.AsSpan(16));

        for (uint i = 0; i < count; i++)
        {
            if (ReadUInt32BigEndian(data.AsSpan(offset)) == 0x1D)
                return (int)ReadUInt32BigEndian(data.AsSpan(offset + 8));

            offset += (int)ReadUInt32BigEndian(data.AsSpan(offset + 4));
        }

        return data.Length;
    }

    /// <summary>The version of the CodeDirectory in slot 0 of the SuperBlob at <paramref name="superBlob" />, which is big-endian on every architecture.</summary>
    private static uint CodeDirectoryVersion(byte[] data, int superBlob)
    {
        if (superBlob + 12 > data.Length)
            return 0;

        uint count = ReadUInt32BigEndian(data.AsSpan(superBlob + 8));
        for (int i = 0; i < count; i++)
        {
            int entry = superBlob + 12 + (i * 8);
            if (ReadUInt32BigEndian(data.AsSpan(entry)) == 0)
                return ReadUInt32BigEndian(data.AsSpan(superBlob + (int)ReadUInt32BigEndian(data.AsSpan(entry + 4)) + 8));
        }

        return 0;
    }

    private static void CompareFat(List<string> diffs, byte[] codesign, byte[] ours, MachLayout.Slice[] c, MachLayout.Slice[] o)
    {
        MachLayout.FatEntry[] ce = MachLayout.ReadFat(codesign);
        MachLayout.FatEntry[] oe = MachLayout.ReadFat(ours);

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
            diffs.Add($"fat layout: codesign [{string.Join(", ", ce.Select(x => $"{x.Offset} align 2^{x.Align}"))}], FastCodeSign [{string.Join(", ", oe.Select(x => $"{x.Offset} align 2^{x.Align}"))}]");

        // Between the header and the first slice, and between slices, there is only padding
        CheckZeroGaps(diffs, "codesign", codesign, ce);
        CheckZeroGaps(diffs, "FastCodeSign", ours, oe);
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

        // codesign writes a version 0x20100 CodeDirectory for a 32-bit file without a deployment target, FastCodeSign a version 0x20400 one. The fields they share
        // must agree; the CMS then signs different CodeDirectories, and the space follows from their sizes, so neither is compared.
        if (cs.Blobs.FirstOrDefault(x => x.Slot == 0) is { } legacyC && os.Blobs.FirstOrDefault(x => x.Slot == 0) is { } legacyO
            && CodeDirectory.Read(legacyC.Data) is { Version: 0x20100 } cdC && CodeDirectory.Read(legacyO.Data) is { Version: 0x20400 } cdO
            && Tolerate(MacKnownDifference.LegacyCodeDirectoryVersion, ref observed))
        {
            if (cdC.Identifier != cdO.Identifier || cdC.HashType != cdO.HashType || cdC.CodeSlots.Length != cdO.CodeSlots.Length || !cdC.SpecialSlots.Zip(cdO.SpecialSlots).All(x => x.First.AsSpan().SequenceEqual(x.Second)))
                diffs.Add($"{name} CodeDirectory: codesign's version 0x20100 and FastCodeSign's version 0x20400 differ in a field they share");

            // Every page but the first, which holds the signature's size fields, must hash the same
            if (!cdC.CodeSlots.Skip(1).Zip(cdO.CodeSlots.Skip(1)).All(x => x.First.AsSpan().SequenceEqual(x.Second)))
                diffs.Add($"{name} CodeDirectory: the code slot hashes differ beyond the first page");

            return;
        }

        // Without --digest-algorithm, codesign signs a file for an old deployment target with a SHA-1 CodeDirectory and an alternate SHA-256 one. FastCodeSign writes
        // the SHA-256 one alone, so it is compared with codesign's alternate. The CMS then differs in the CodeDirectory hashes it signs, and is not compared.
        bool dual = false;
        if (tc.DefaultDigest && cs.Blobs.FirstOrDefault(x => x.Slot is >= 0x1000 and < 0x1005) is { } alternate && !os.Blobs.Any(x => x.Slot is >= 0x1000 and < 0x1005)
            && cs.Blobs.First(x => x.Slot == 0) is { } sha1 && CodeDirectory.Read(sha1.Data).HashType == 1 && CodeDirectory.Read(alternate.Data).HashType == 2
            && Tolerate(MacKnownDifference.DualCodeDirectories, ref observed))
        {
            dual = true;
            cs = cs with { Blobs = [.. cs.Blobs.Where(x => x.Slot != 0 && x != alternate && x.Slot != MachLayout.CmsSlot).Prepend(alternate with { Slot = 0 })] };
            os = os with { Blobs = [.. os.Blobs.Where(x => x.Slot != MachLayout.CmsSlot)] };
        }

        if (!dual)
            CheckSpace(diffs, name, cs, os);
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

        // Blobs
        string cSlots = string.Join(", ", cs.Blobs.Select(x => SlotName(x.Slot)));
        string oSlots = string.Join(", ", os.Blobs.Select(x => SlotName(x.Slot)));
        if (cSlots != oSlots)
            diffs.Add($"{name} blobs: codesign [{cSlots}], FastCodeSign [{oSlots}]");

        bool entitlementsFormat = false;
        bool requirementsAnchor = false;
        foreach (MachLayout.Blob cb in cs.Blobs.Where(x => x.Magic != MachLayout.CodeDirectoryMagic && x.Slot != MachLayout.CmsSlot))
        {
            MachLayout.Blob? ob = os.Blobs.FirstOrDefault(x => x.Slot == cb.Slot);
            if (ob == null || cb.Data.AsSpan().SequenceEqual(ob.Data))
                continue;

            if (cb.Slot == EntitlementsSlot && IsSameEntitlements(tc, cb.Data, ob.Data) && Tolerate(MacKnownDifference.EntitlementsXmlFormat, ref observed))
                entitlementsFormat = true;
            else if (cb.Slot == RequirementsSlot && IsNonAppleAnchorDifference(tc, cb.Data, ob.Data) && Tolerate(MacKnownDifference.NonAppleRequirementAnchor, ref observed))
                requirementsAnchor = true;
            else
                CheckBytes(diffs, $"{name} {SlotName(cb.Slot)}", cb.Data, ob.Data);
        }

        CodeDirectoryContext context = new CodeDirectoryContext(patchedOffsets, entitlementsFormat, requirementsAnchor);
        bool directoriesEqual = true;

        foreach (MachLayout.Blob cb in cs.Blobs.Where(x => x.Magic == MachLayout.CodeDirectoryMagic))
        {
            MachLayout.Blob? ob = os.Blobs.FirstOrDefault(x => x.Slot == cb.Slot);
            if (ob == null || cb.Data.AsSpan().SequenceEqual(ob.Data))
                continue;

            directoriesEqual = false;
            CompareCodeDirectory(diffs, $"{name} {SlotName(cb.Slot)}", cb.Data, ob.Data, context);
        }

        MachLayout.Blob? cCms = cs.Blobs.FirstOrDefault(x => x.Slot == MachLayout.CmsSlot);
        MachLayout.Blob? oCms = os.Blobs.FirstOrDefault(x => x.Slot == MachLayout.CmsSlot);

        if (dual)
            return;

        if (cCms == null || oCms == null)
            diffs.Add($"{name} CMS: codesign {(cCms == null ? "none" : "present")}, FastCodeSign {(oCms == null ? "none" : "present")}");
        else
            CompareCms(diffs, $"{name} CMS", Unwrap(cCms.Data), Unwrap(oCms.Data), cs.Blobs, os.Blobs, directoriesEqual, tc.Timestamp, ref observed);
    }

    /// <summary>Checks the space each signer reserved for the SuperBlob against codesign's rule.</summary>
    private static void CheckSpace(List<string> diffs, string name, MachLayout.Signature cs, MachLayout.Signature os)
    {
        int cExpected = Space(cs);
        if (cs.DataSize != cExpected)
            diffs.Add($"{name} codesign reserved {cs.DataSize} bytes for the signature, not {cExpected} as its rule gives; the harness's rule is wrong");

        if (os.DataSize != Space(os))
            diffs.Add($"{name} FastCodeSign reserved {os.DataSize} bytes for the signature, not {Space(os)} as codesign's rule gives");
    }

    /// <summary>
    /// The SuperBlob header, an index entry per blob, the blobs other than the CMS, the CMS blob header and 18,000 bytes for the CMS, aligned to 16 bytes.
    /// codesign estimates a CodeDirectory of version 0x20500 or later without the 8 bytes of its runtime fields, so they are not counted.
    /// </summary>
    private static int Space(MachLayout.Signature signature)
    {
        int indexes = signature.Blobs.Length;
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
    /// <summary>
    /// True when the requirements differ only in the anchor of the designated requirement: FastCodeSign's "certificate leaf = H" against the certificate
    /// that codesign's rule for non-Apple signers picks (DRMaker::nonAppleAnchor in Apple's Security framework). From the leaf, it climbs the chain while each CA has the
    /// leaf's Organization, and names the anchor when it reaches it. A leaf without an Organization stays the leaf.
    /// </summary>
    private static bool IsNonAppleAnchorDifference(MachCase tc, byte[] codesign, byte[] ours)
    {
        X509Certificate2[] chain = [SigningKeys.Get(tc.Key), .. SigningKeys.GetIntermediates(tc.Key)];
        X509Certificate2 root = SigningKeys.GetRoot(tc.Key);
        if (root.Thumbprint != chain[^1].Thumbprint)
            chain = [.. chain, root];

        string? organization = Organization(chain[0]);
        int slot = 0;

        if (organization != null)
        {
            while (slot + 1 < chain.Length && Organization(chain[slot + 1]) == organization)
                slot++;

            if (slot == chain.Length - 1)
                slot = -1;
        }

        if (slot == 0)
            return false;

        byte[] leaf = AnchorHash(0, chain[0]);
        byte[] expected = AnchorHash(slot, chain[slot == -1 ? chain.Length - 1 : slot]);

        int at = ours.AsSpan().IndexOf(leaf);
        if (at < 0)
            return false;

        byte[] rewritten = [.. ours];
        expected.CopyTo(rewritten, at);
        return rewritten.AsSpan().SequenceEqual(codesign);

        // opAnchorHash, the certificate slot, and the SHA-1 hash as a length-prefixed blob
        static byte[] AnchorHash(int slot, X509Certificate2 certificate)
        {
            byte[] data = new byte[12 + 20];
            WriteUInt32BigEndian(data, 4);
            WriteInt32BigEndian(data.AsSpan(4), slot);
            WriteUInt32BigEndian(data.AsSpan(8), 20);
            CryptographicOperations.HashData(HashAlgorithmName.SHA1, certificate.RawData).CopyTo(data, 12);
            return data;
        }

        static string? Organization(X509Certificate2 certificate)
            => certificate.SubjectName.EnumerateRelativeDistinguishedNames().Where(x => x.GetSingleElementType().Value == "2.5.4.10").Select(x => x.GetSingleElementValue()).FirstOrDefault();
    }

    private static bool IsSameEntitlements(MachCase tc, byte[] codesign, byte[] ours)
    {
        if (tc.Entitlements == null || !codesign.AsSpan(8).SequenceEqual(System.Text.Encoding.UTF8.GetBytes(MacSigners.EntitlementsPlist(tc.Entitlements))))
            return false;

        try
        {
            XElement dict = XDocument.Parse(System.Text.Encoding.UTF8.GetString(ours, 8, ours.Length - 8)).Root?.Element("dict") ?? throw new InvalidDataException("No dict.");
            XElement[] items = [.. dict.Elements()];
            if (items.Length % 2 != 0)
                return false;

            string[] keys = [.. items.Where((_, i) => i % 2 == 0).Select(x => x.Name.LocalName == "key" ? x.Value : "")];
            string?[] values = [.. items.Where((_, i) => i % 2 == 1).Select(Canonical)];
            return keys.SequenceEqual(tc.Entitlements.Select(x => x.Key)) && values.SequenceEqual(tc.Entitlements.Select(x => x.Canonical()));
        }
        catch (System.Xml.XmlException)
        {
            return false;
        }

        // The same canonical form as Entitlement.Canonical, or null for anything else
        static string? Canonical(XElement e) => e.Name.LocalName switch
        {
            "true" when !e.HasElements => "true",
            "false" when !e.HasElements => "false",
            "string" => "string:" + e.Value,
            "integer" => "integer:" + e.Value,
            "array" when e.Elements().All(x => x.Name.LocalName == "string") => "array:[" + string.Join('|', e.Elements().Select(x => x.Value)) + "]",
            _ => null
        };
    }

    private sealed record CodeDirectoryContext(HashSet<int> PatchedOffsets, bool EntitlementsFormat, bool RequirementsAnchor);

    private static void CompareCodeDirectory(List<string> diffs, string name, byte[] c, byte[] o, CodeDirectoryContext ctx)
    {
        CodeDirectory cd = CodeDirectory.Read(c);
        CodeDirectory od = CodeDirectory.Read(o);
        List<string> fields = [];

        foreach (string field in cd.Fields.Select(x => x.Name).Union(od.Fields.Select(x => x.Name)))
        {
            object? cv = cd.Get(field);
            object? ov = od.Get(field);

            if (!Equals(cv, ov))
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
                (int)EntitlementsSlot => ctx.EntitlementsFormat && ch != null && oh != null,
                (int)RequirementsSlot => ctx.RequirementsAnchor && ch != null && oh != null,
                _ => false
            };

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

    private static void CompareCms(List<string> diffs, string name, byte[] c, byte[] o, MachLayout.Blob[] cBlobs, MachLayout.Blob[] oBlobs, bool directoriesEqual, bool timestamp, ref MacKnownDifference observed)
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
                CompareDigest(diffs, $"{name} digestAlgorithms[{i}]", cd.DigestAlgorithms[i], od.DigestAlgorithms[i], ref observed);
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
        CompareDigest(diffs, $"{name} signer digest algorithm", cs.DigestAlgorithm, os.DigestAlgorithm, ref observed);
        if (Describe(cs.SignatureAlgorithm) != Describe(os.SignatureAlgorithm))
            diffs.Add($"{name} signature algorithm: codesign {Describe(cs.SignatureAlgorithm)}, FastCodeSign {Describe(os.SignatureAlgorithm)}");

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

        // The timestamp tokens, from the harness's timestamp authority, are compared as on Windows
        KnownDifference timestampObserved = KnownDifference.None;
        TimestampComparer.Compare(diffs, name, cs.UnsignedAttributes, cs.Signature, os.UnsignedAttributes, os.Signature, timestamp ? HashAlgorithmName.SHA256 : null, ref timestampObserved, "codesign", TimestampComparer.TimeStampTokenOid);
        if (timestampObserved != KnownDifference.None)
            diffs.Add($"{name} timestamp: the tokens differ in {timestampObserved}");

        CheckSelf(diffs, $"{name} codesign", c, cBlobs);
        CheckSelf(diffs, $"{name} FastCodeSign", o, oBlobs);
    }

    /// <summary>Both use SHA-256. codesign writes NULL parameters, and FastCodeSign omits them.</summary>
    private static void CompareDigest(List<string> diffs, string name, CmsComparer.AlgorithmId c, CmsComparer.AlgorithmId o, ref MacKnownDifference observed)
    {
        bool parametersKnown = c.Parameters != null && c.Parameters.AsSpan().SequenceEqual(DerNull) && o.Parameters == null && Tolerate(MacKnownDifference.AbsentDigestParameters, ref observed);
        bool parametersEqual = c.Parameters.AsSpan().SequenceEqual(o.Parameters) && (c.Parameters == null) == (o.Parameters == null);
        if ((!parametersEqual && !parametersKnown) || c.Oid != o.Oid)
            diffs.Add($"{name}: codesign {Describe(c)}, FastCodeSign {Describe(o)}");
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
