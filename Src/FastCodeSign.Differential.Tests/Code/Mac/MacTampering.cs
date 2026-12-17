using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Mutations of signed Mach-O files, and the signed inputs they apply to. Each mutation changes the first slice, unless it says otherwise.</summary>
[SupportedOSPlatform("macos")]
internal static class MacTampering
{
    internal static readonly MachMutation[] Mutations =
    [
        new MachMutation("code byte flipped", s => Flip(s, First(s), x => x.Signature!.DataOffset / 2), Expectation.BothReject),
        new MachMutation("code byte flipped in the last slice", s => Flip(s, Last(s), x => x.Signature!.DataOffset / 2), Expectation.BothReject),
        new MachMutation("Mach header flags changed", s => Flip(s, First(s), _ => 24), Expectation.BothReject),
        new MachMutation("load command byte flipped", s => Flip(s, First(s), _ => 32 + 8), Expectation.BothReject),
        new MachMutation("LC_CODE_SIGNATURE datasize reduced by 16", s =>
        {
            MachLayout.Slice slice = First(s);
            int field = slice.Offset + slice.Signature!.DataSizeField;
            WriteUInt32LittleEndian(s.AsSpan(field), ReadUInt32LittleEndian(s.AsSpan(field)) - 16);
            return s;
        }, Expectation.BothReject),
        new MachMutation("CodeDirectory identifier byte flipped", s => FlipInBlob(s, 0, d => (int)ReadUInt32BigEndian(d.AsSpan(20))), Expectation.BothReject),
        new MachMutation("CodeDirectory flags changed", s => FlipInBlob(s, 0, _ => 15), Expectation.BothReject),
        new MachMutation("CodeDirectory first code slot flipped", s => FlipInBlob(s, 0, d => (int)ReadUInt32BigEndian(d.AsSpan(16))), Expectation.BothReject),
        new MachMutation("CodeDirectory last code slot flipped", s => FlipInBlob(s, 0, d => d.Length - 1), Expectation.BothReject),
        new MachMutation("CodeDirectory Requirements slot flipped", s => FlipInBlob(s, 0, d => (int)ReadUInt32BigEndian(d.AsSpan(16)) - (2 * d[36])), Expectation.BothReject),
        new MachMutation("Requirements byte flipped", s => FlipInBlob(s, 2, d => d.Length - 1), Expectation.BothReject),
        new MachMutation("Entitlements byte flipped", s => FlipInBlob(s, 5, d => d.Length - 20), Expectation.BothReject, true),
        new MachMutation("DER entitlements byte flipped", s => FlipInBlob(s, 7, d => d.Length - 1), Expectation.BothReject, true),
        new MachMutation("CMS signature byte flipped", s => FlipInBlob(s, MachLayout.CmsSlot, d =>
        {
            SignedCms cms = new SignedCms();
            cms.Decode(d.AsSpan(8));
            return Unique(d, cms.SignerInfos[0].GetSignature()) + 10;
        }), Expectation.BothReject),
        // A byte of the certificate's issuer name: the CMS signer identifier no longer matches the certificate. codesign then finds the original certificate by issuer
        // and serial number in the harness's keychains and accepts the file; without them it rejects it. So only FastCodeSign's verdict is checked.
        new MachMutation("CMS certificate issuer byte flipped", s => FlipInBlob(s, MachLayout.CmsSlot, d =>
        {
            SignedCms cms = new SignedCms();
            cms.Decode(d.AsSpan(8));
            byte[] certificate = cms.Certificates[0].RawData;
            byte[] issuer = cms.Certificates[0].IssuerName.RawData;
            return Unique(d, certificate) + certificate.AsSpan().IndexOf(issuer) + issuer.Length - 3; // The issuer comes before the subject, which is the same name
        }), Expectation.FastCodeSignRejects),

        // The last byte of the certificate's own signature: the signer identifier still matches, but the certificate is no longer the one the designated requirement names
        new MachMutation("CMS certificate signature byte flipped", s => FlipInBlob(s, MachLayout.CmsSlot, d =>
        {
            SignedCms cms = new SignedCms();
            cms.Decode(d.AsSpan(8));
            byte[] certificate = cms.Certificates[0].RawData;
            return Unique(d, certificate) + certificate.Length - 1;
        }), Expectation.Agree),
        new MachMutation("CMS zeroed", s =>
        {
            (MachLayout.Slice slice, int offset, byte[] blob) = FindBlob(s, MachLayout.CmsSlot);
            s.AsSpan(slice.Offset + slice.Signature!.DataOffset + offset + 8, blob.Length - 8).Clear();
            return s;
        }, Expectation.BothReject),
        new MachMutation("byte after the SuperBlob changed", s =>
        {
            MachLayout.Slice slice = First(s);
            s[slice.Offset + slice.Signature!.DataOffset + slice.Signature.SuperBlobLength + 3] = 0x5A;
            return s;
        }, Expectation.Agree),
        new MachMutation("byte appended to the file", s => [.. s, 0x00], Expectation.BothReject),

        // The CMS signs the CodeDirectory hashes as attributes, so changing one breaks the signature
        new MachMutation("CMS CDHashes plist attribute byte flipped", s => FlipInBlob(s, MachLayout.CmsSlot, d => Unique(d, SignedAttribute(d, "1.2.840.113635.100.9.1")) + 20), Expectation.BothReject),

        // The fat header is not signed: reordering the slices or changing an entry's CPU type changes no slice
        new MachMutation("universal slices reordered", s =>
        {
            int count = (int)ReadUInt32BigEndian(s.AsSpan(4));
            byte[] first = s.AsSpan(8, 20).ToArray();
            s.AsSpan(8 + ((count - 1) * 20), 20).CopyTo(s.AsSpan(8));
            first.CopyTo(s, 8 + ((count - 1) * 20));
            return s;
        }, Expectation.Agree, NeedsFat: true),
        new MachMutation("universal entry CPU subtype changed", s =>
        {
            s[8 + 7] ^= 0x01;
            return s;
        }, Expectation.Agree, NeedsFat: true),


        // A SHA-1 CodeDirectory with an alternate SHA-256 one: the CMS signs the hashes of both, so each must still match
        new MachMutation("alternate CodeDirectory first code slot flipped", s => FlipInBlob(s, AlternateSlot, d => (int)ReadUInt32BigEndian(d.AsSpan(16))), Expectation.BothReject, NeedsAlternate: true, Known: MacKnownDifference.AlternateCodeDirectoryNotVerified),
        new MachMutation("alternate CodeDirectory identifier byte flipped", s => FlipInBlob(s, AlternateSlot, d => (int)ReadUInt32BigEndian(d.AsSpan(20))), Expectation.BothReject, NeedsAlternate: true, Known: MacKnownDifference.AlternateCodeDirectoryNotVerified),
        new MachMutation("alternate CodeDirectory removed from the index", s => RemoveIndexEntry(s, AlternateSlot, null), Expectation.Agree, NeedsAlternate: true, Known: MacKnownDifference.AlternateCodeDirectoryNotVerified),
        new MachMutation("SHA-1 CodeDirectory replaced by the alternate", s => RemoveIndexEntry(s, AlternateSlot, 0), Expectation.Agree, NeedsAlternate: true, Known: MacKnownDifference.AlternateCodeDirectoryNotVerified)

    ];

    /// <summary>Thin and universal executables, one with entitlements and the hardened runtime, each signed by codesign and by FastCodeSign.</summary>
    internal static IEnumerable<MachTamperInput> Inputs()
    {
        foreach (string id in (string[])["built/x86_64/exe/macos11", "built/arm64/exe/macos11", "built/fat/exe/macos11", "options/x86_64/runtime-and-entitlements"])
        {
            MachCase tc = MachCases.Get(id);
            byte[] input = tc.Input();
            yield return new MachTamperInput($"{id}, codesign", MacSigners.SignWithCodesign(input, tc), tc.Entitlements != null);
            yield return new MachTamperInput($"{id}, FastCodeSign", MacSigners.SignWithFastCodeSign(input, tc), tc.Entitlements != null);
        }

        // codesign alone writes a SHA-1 CodeDirectory with an alternate SHA-256 one
        yield return DualInput();
    }

    /// <summary>An executable for macOS 10.9 that codesign signed with a SHA-1 CodeDirectory and an alternate SHA-256 one.</summary>
    internal static MachTamperInput DualInput()
    {
        MachCase dual = MachCases.Get("digest/x86_64/default-macos10.9");
        return new MachTamperInput("digest/x86_64/default-macos10.9, codesign", MacSigners.SignWithCodesign(dual.Input(), dual), false, true);
    }

    private const uint AlternateSlot = 0x1000;

    /// <summary>
    /// Removes the first slice's index entry for <paramref name="slot" />. With <paramref name="replacing" />, the entry of that slot points at the removed entry's blob instead.
    /// The blobs stay where they are, and the freed entry is zeroed.
    /// </summary>
    private static byte[] RemoveIndexEntry(byte[] s, uint slot, uint? replacing)
    {
        MachLayout.Slice slice = First(s);
        int start = slice.Offset + slice.Signature!.DataOffset;
        Span<byte> superBlob = s.AsSpan(start);
        int count = (int)ReadUInt32BigEndian(superBlob[8..]);
        int index = IndexOf(slot);
        uint blobOffset = ReadUInt32BigEndian(superBlob[(16 + (index * 8))..]);

        if (replacing is uint target)
        {
            int replaced = IndexOf(target);
            WriteUInt32BigEndian(superBlob[(16 + (replaced * 8))..], blobOffset);
        }

        superBlob[(12 + ((index + 1) * 8))..(12 + (count * 8))].CopyTo(superBlob[(12 + (index * 8))..]);
        superBlob.Slice(12 + ((count - 1) * 8), 8).Clear();
        WriteUInt32BigEndian(superBlob[8..], (uint)(count - 1));
        return s;

        int IndexOf(uint wanted) => Enumerable.Range(0, count).Single(i => ReadUInt32BigEndian(s.AsSpan(start + 12 + (i * 8))) == wanted);
    }

    private static MachLayout.Slice First(byte[] s) => MachLayout.Read(s)[0];

    private static MachLayout.Slice Last(byte[] s) => MachLayout.Read(s)[^1];

    private static byte[] Flip(byte[] s, MachLayout.Slice slice, Func<MachLayout.Slice, int> offset)
    {
        s[slice.Offset + offset(slice)] ^= 0x01;
        return s;
    }

    /// <summary>Flips a bit of a blob of the first slice's SuperBlob, at an offset in the blob.</summary>
    private static byte[] FlipInBlob(byte[] s, uint slot, Func<byte[], int> offset)
    {
        (MachLayout.Slice slice, int blobOffset, byte[] blob) = FindBlob(s, slot);
        s[slice.Offset + slice.Signature!.DataOffset + blobOffset + offset(blob)] ^= 0x01;
        return s;
    }

    private static (MachLayout.Slice Slice, int Offset, byte[] Blob) FindBlob(byte[] s, uint slot)
    {
        MachLayout.Slice slice = First(s);
        ReadOnlySpan<byte> superBlob = s.AsSpan(slice.Offset + slice.Signature!.DataOffset);
        int count = (int)ReadUInt32BigEndian(superBlob[8..]);

        for (int i = 0; i < count; i++)
        {
            if (ReadUInt32BigEndian(superBlob[(12 + (i * 8))..]) != slot)
                continue;

            int offset = (int)ReadUInt32BigEndian(superBlob[(16 + (i * 8))..]);
            return (slice, offset, slice.Signature.Blobs.Single(x => x.Slot == slot).Data);
        }

        throw new InvalidDataException($"The signature has no blob in slot {slot:X}.");
    }

    /// <summary>The encoded value of a signed attribute of the CMS in the blob.</summary>
    private static byte[] SignedAttribute(byte[] blob, string oid)
    {
        SignedCms cms = new SignedCms();
        cms.Decode(blob.AsSpan(8));
        return cms.SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>().Single(x => x.Oid.Value == oid).Values[0].RawData;
    }

    /// <summary>The offset of <paramref name="value" />, which must occur exactly once, so a mutation cannot change something else by accident.</summary>
    private static int Unique(byte[] data, byte[] value)
    {
        int at = data.AsSpan().IndexOf(value);
        if (at < 0 || data.AsSpan(at + 1).IndexOf(value) >= 0)
            throw new CryptographicException("The value is not found exactly once in the blob.");

        return at;
    }
}
