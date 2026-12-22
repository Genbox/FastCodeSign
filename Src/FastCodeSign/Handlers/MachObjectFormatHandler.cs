using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Xml;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.Models;
using static Genbox.FastCodeSign.Internal.MachObject.MachBinaryPrimitives;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Supports macOS Mach Object files.
/// </summary>
public sealed class MachObjectFormatHandler : IFormatHandler
{
    /// <summary>
    /// The code's CDHash, which a bundle seal and a cdhash requirement name: the hash of its strongest CodeDirectory, SHA-384, then SHA-256, then SHA-1
    /// (CodeDirectory::bestHashOf in Security), cut to 20 bytes. It is read from the signed hash attribute, which has a value for each CodeDirectory.
    /// </summary>
    private static readonly HashAlgorithmName[] HashPriorities = [HashAlgorithmName.SHA384, HashAlgorithmName.SHA256, HashAlgorithmName.SHA1];

    // See https://github.com/aidansteele/osx-abi-macho-file-format-reference
    // - Requirements: https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements
    // - Entitlements: https://developer.apple.com/documentation/bundleresources/entitlements
    // - Info.plist: https://developer.apple.com/library/archive/documentation/General/Reference/InfoPlistKeyReference/Articles/AboutInformationPropertyListFiles.html

    // Note: This is not byte-identical with macOS's CodeSign tool. Differences:
    // - It encodes in BER, not DER. (DER is preferred for crypto)
    // - It uses DER order of attributes (sorted by OID).
    // - It adds null parameters to digests (Legacy)

    public int MinValidSize => CodeDirectoryBuilder.PageSize; // Since Yosemite 10.10.5 it must be at least PageSize. See https://github.com/apple-oss-distributions/xnu/blob/e3723e1f17661b24996789d8afc084c0c3303b26/bsd/kern/kern_exec.c#L873

    // Apple's code signing policy rejects a certificate without the code signing EKU, even one without an EKU extension ("Invalid Extended Key Usage for policy")
    bool IFormatHandler.RequiresExplicitExtendedKeyUsage => true;
    bool IFormatHandler.ConsidersExpirationByDefault => false;
    public string[] ValidExt => []; // Mach Objects usually don't have extensions

    public bool IsValidHeader(ReadOnlySpan<byte> data)
    {
        uint magic = ReadUInt32BigEndian(data);
        return magic is (uint)MachMagic.MachMagicBE or (uint)MachMagic.MachMagicLE or (uint)MachMagic.MachMagic64BE or (uint)MachMagic.MachMagic64LE;
    }

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => MachOContext.Create(data);

    ReadOnlySpan<byte> IFormatHandler.ExtractSignature(IContext context, ReadOnlySpan<byte> data)
    {
        MachOContext obj = (MachOContext)context;
        Debug.Assert(obj.CodeSignature != null);

        if ((ulong)obj.CodeSignature.DataOffset + obj.CodeSignature.DataSize > (ulong)data.Length)
            throw new InvalidDataException("The code signature data is truncated.");

        //Read the SuperBlob
        ReadOnlySpan<byte> sbSpan = data.Slice((int)obj.CodeSignature.DataOffset, (int)obj.CodeSignature.DataSize);
        if (sbSpan.Length < SuperBlobHeader.StructSize)
            throw new InvalidDataException("The code signature superblob is truncated.");

        SuperBlobHeader sbHeader = SuperBlobHeader.Read(sbSpan);

        if (sbHeader.Magic != CsMagic.EmbeddedSignature || sbHeader.Count == 0) //Not embedded or there are no slots in the SuperBlob
            return ReadOnlySpan<byte>.Empty;

        if (sbHeader.Length < SuperBlobHeader.StructSize || sbHeader.Length > sbSpan.Length || (ulong)sbHeader.Count * BlobIndex.StructSize > sbHeader.Length - SuperBlobHeader.StructSize)
            throw new InvalidDataException("The code signature blob index is truncated.");

        sbSpan = sbSpan[..(int)sbHeader.Length];

        //Read the index structures right after the SuperBlob header
        for (int i = 0; i < sbHeader.Count; i++)
        {
            int indexOffset = SuperBlobHeader.StructSize + (i * BlobIndex.StructSize);
            if (indexOffset + BlobIndex.StructSize > sbSpan.Length)
                throw new InvalidDataException("The code signature blob index is truncated.");

            BlobIndex blobIndex = BlobIndex.Read(sbSpan[indexOffset..]);

            if (blobIndex.Type != CsSlot.Signature)
                continue;

            if (blobIndex.Offset > sbSpan.Length || (ulong)blobIndex.Offset + BlobWrapper.StructSize > (ulong)sbSpan.Length)
                throw new InvalidDataException("The code signature blob is truncated.");

            ReadOnlySpan<byte> blobSpan = sbSpan[(int)blobIndex.Offset..];
            BlobWrapper bh = BlobWrapper.Read(blobSpan);

            if (bh.Type != CsMagic.BlobWrapper) //Guard against corrupt files
                return ReadOnlySpan<byte>.Empty;

            if (bh.Length < BlobWrapper.StructSize || bh.Length > blobSpan.Length)
                throw new InvalidDataException("The code signature blob is truncated.");

            // The CMS ASN1 is the payload of the wrapper
            return blobSpan.Slice(BlobWrapper.StructSize, (int)bh.Length - BlobWrapper.StructSize); //Length includes the header. We don't need the header.
        }

        return ReadOnlySpan<byte>.Empty; // We did not manage to find the CMS blob
    }

    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        MachOContext obj = (MachOContext)context;
        Debug.Assert(obj.CodeSignature != null);

        if ((ulong)obj.CodeSignature.DataOffset + obj.CodeSignature.DataSize > (ulong)data.Length)
            throw new InvalidDataException("The code signature data is truncated.");

        // The signature is the last thing in the file, and codesign rejects a file with data after it: that data is not covered by the signature
        if ((ulong)obj.CodeSignature.DataOffset + obj.CodeSignature.DataSize != (ulong)data.Length)
            throw new InvalidDataException("The Mach Object has data after the code signature.");

        //If there is no signature, we cannot just hash the file, since Mach Object signatures require external files such as entitlement and requirements
        //We cannot require the caller to provide this data, so we simply tell them we are unable to hash unsigned files. That's what macOS's CodeSign does also.
        if (!obj.IsSigned)
            throw new InvalidOperationException("Mach Object does not support stable hashing");

        ReadOnlySpan<byte> cdSpan = GetCodeDirectory(obj, data);
        if (cdSpan.Length < CodeDirectoryHeader.StructSize)
            throw new InvalidDataException("The CodeDirectory is truncated.");

        if (CodeDirectoryBuilder.GetHashType(hashAlgorithm) != cdSpan[37])
            throw new InvalidDataException("The CodeDirectory hash type does not match the hash algorithm.");

        return ComputeCodeDirectoryHash(obj, data, cdSpan);
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        MachOContext obj = (MachOContext)context;
        Debug.Assert(obj.CodeSignature != null);

        //Remove the LC_CODE_SIGNATURE command from the list of load commands. It is the last command in the list.
        const uint size = LoadCommandHeader.StructSize + CodeSignatureHeader.StructSize;

        int expectedCodeSignatureOffset = checked(((obj.Is64Bit ? 32 : 28) + (int)obj.MachHeader.SizeOfCommands) - CodeSignatureHeader.StructSize);
        if (obj.LinkEdit.FileOffset > ulong.MaxValue - obj.LinkEdit.FileSize)
            throw new InvalidDataException("The __LINKEDIT section has invalid bounds.");

        ulong linkEditEnd = obj.LinkEdit.FileOffset + obj.LinkEdit.FileSize;
        ulong codeSignatureEnd = (ulong)obj.CodeSignature.DataOffset + obj.CodeSignature.DataSize;
        if (obj.CodeSignature.Offset != expectedCodeSignatureOffset)
            throw new InvalidDataException("The LC_CODE_SIGNATURE command must be the last load command to remove it safely.");

        if (obj.CodeSignature.DataOffset < obj.LinkEdit.FileOffset || obj.CodeSignature.DataSize > obj.LinkEdit.FileSize || codeSignatureEnd != linkEditEnd || linkEditEnd != (ulong)data.Length)
            throw new InvalidDataException("The code signature must be the final __LINKEDIT data to remove it safely.");

        //Clear the LC header and the LC_CODE_SIGNATURE command entry
        data.Slice(obj.CodeSignature.Offset - LoadCommandHeader.StructSize, (int)size).Clear();

        //Update Mach Object header
        bool le = obj.IsLittleEndian;
        WriteU32(data[16..], obj.MachHeader.NumberOfCommands - 1, le);
        WriteU32(data[20..], obj.MachHeader.SizeOfCommands - size, le);

        //Note: This leaves a 16-byte gap at the end of the load commands, but that's fine.

        // Shrink __LINKEDIT.filesize. Like codesign --remove-signature, the vmsize stays as signing made it, and the padding before the signature stays
        ulong newFileSize = obj.LinkEdit.FileSize - obj.CodeSignature.DataSize;

        if (obj.Is64Bit)
            WriteU64(data[(obj.LinkEdit.Offset + 48)..], newFileSize, le); // filesize
        else
            WriteU32(data[(obj.LinkEdit.Offset + 36)..], (uint)newFileSize, le); // filesize

        return obj.CodeSignature.DataSize;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        MachOContext obj = (MachOContext)context;

        ReadOnlySpan<byte> original = allocation.GetSpan();
        int oldSize = original.Length;
        CodeDirectoryBuilder.MachObjectInfo info = (CodeDirectoryBuilder.MachObjectInfo)signature.SignatureInfo!;

        ulong codeLimit = info.CodeLimit;
        int padLen = info.PaddingLength;
        uint sbSize = info.SuperBlockSize;

        SortedList<CsSlot, ReadOnlyMemory<byte>> blobs = new SortedList<CsSlot, ReadOnlyMemory<byte>>(info.Blobs); //We copy the collection to avoid duplicating the signature blob on multiple calls to WriteSignature

        // An ad hoc signature has an empty blob wrapper in the signature slot, as codesign writes it
        byte[] cmsBytes = signature.SignedCms?.Encode() ?? [];
        blobs.Add(CsSlot.Signature, cmsBytes);

        uint requiredSize = checked((uint)(SuperBlobHeader.StructSize + BlobWrapper.StructSize + blobs.Sum(x => x.Value.Length + BlobIndex.StructSize)));

        // FCS-006: Capacity is validated before any persistent Mach-O header or allocation mutation.
        if (requiredSize > sbSize)
            throw new InvalidOperationException($"The encoded CMS requires {requiredSize} bytes, exceeding the reserved Mach-O signature capacity of {sbSize} bytes.");

        uint newSize = checked((uint)(oldSize + padLen + sbSize));
        byte[] staged = new byte[newSize];
        original.CopyTo(staged);
        CodeDirectoryBuilder.WriteHeaders(staged, obj, codeLimit, padLen, sbSize);

        //Set the span at after the file where the SB begins
        Span<byte> data = staged.AsSpan(oldSize + padLen);

        // Write the SuperBlob header
        WriteUInt32BigEndian(data[..], (uint)CsMagic.EmbeddedSignature);
        WriteUInt32BigEndian(data[4..], (uint)(SuperBlobHeader.StructSize + blobs.Sum(x => x.Value.Length + BlobIndex.StructSize) + BlobWrapper.StructSize)); //The BlobWrapper is for the CMS blob
        WriteUInt32BigEndian(data[8..], (uint)blobs.Count);
        data = data[SuperBlobHeader.StructSize..];

        //Write all the SuperBlob payload headers
        int dataOffset = SuperBlobHeader.StructSize + (blobs.Count * BlobIndex.StructSize);

        foreach (KeyValuePair<CsSlot, ReadOnlyMemory<byte>> blob in blobs)
        {
            //Write a blob index
            WriteUInt32BigEndian(data, (uint)blob.Key);
            WriteUInt32BigEndian(data[4..], (uint)dataOffset);
            data = data[8..];
            dataOffset += blob.Value.Length;
        }

        //Write the payloads
        foreach (KeyValuePair<CsSlot, ReadOnlyMemory<byte>> blob in blobs)
        {
            // Wrap CMS in a blob wrapper. We do it here to avoid creating a buffer after encoding the CMS just to add a wrapper to the byte-array
            if (blob.Key == CsSlot.Signature)
            {
                WriteUInt32BigEndian(data, (uint)CsMagic.BlobWrapper);
                WriteUInt32BigEndian(data[4..], (uint)blob.Value.Length + 8);
                data = data[8..];
            }

            //Write the actual blob
            blob.Value.Span.CopyTo(data);
            data = data[blob.Value.Length..];
        }

        // FCS-006: Stage every fallible serialization step before growing or mutating the persistent allocation.
        try
        {
            allocation.SetLength(newSize);
            Span<byte> destination = allocation.GetSpan();
            if (destination.Length != staged.Length)
                throw new InvalidOperationException("The allocation did not grow to the requested Mach-O signature size.");

            staged.CopyTo(destination);
        }
        catch
        {
            try
            {
                allocation.SetLength((uint)oldSize);
            }
            catch
            {
                // IAllocation has no transaction primitive; preserve the original failure when rollback is unavailable.
            }

            throw;
        }
    }

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner) => ((IFormatHandler)this).CreateSignature(context, data, signOptions, formatOptions, configureSigner, null);

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner, string? fileName)
    {
        MachObjectFormatOptions options = GetOptions(formatOptions);
        string identifier = ResolveIdentifier(options, data, signOptions, fileName);
        return CreateSliceSignature(context, data, signOptions, options, identifier, configureSigner, CodeDirectoryBuilder.ChooseHashAlgorithms(signOptions, [(MachOContext)context]), options.Preserved?[0]);
    }

    IFormatOptions? IFormatHandler.PreserveMetadata(IContext context, ReadOnlySpan<byte> data, IFormatOptions? options) => options is MachObjectFormatOptions { PreserveMetadata: not MachObjectPreserveMetadata.None } opt ? opt.WithPreserved([PreservedMetadata.Read(data, opt.PreserveMetadata)]) : options;

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
    {
        digest = null;
        algo = default;

        if (signedCms.SignerInfos.Count == 0)
            return false;

        SignerInfo si = signedCms.SignerInfos[0]; //We assume a single signer

        CryptographicAttributeObject? attr = si.SignedAttributes
                                               .Cast<CryptographicAttributeObject>()
                                               .FirstOrDefault(a => a.Oid.Value == OidConstants.AppleHashAttrOid);

        if (attr is null || attr.Values.Count == 0)
            return false;

        try
        {
            AsnReader reader = new AsnReader(attr.Values[0].RawData, AsnEncodingRules.DER);
            AsnReader seq = reader.ReadSequence();
            algo = OidHelper.OidToHashAlgorithm(seq.ReadObjectIdentifier());
            digest = seq.ReadOctetString();
        }
        catch (Exception ex) when (ex is AsnContentException or NotSupportedException)
        {
            digest = null;
            algo = default;
            return false;
        }

        // A CodeDirectory can only be hashed with the CS_HASHTYPE_* algorithms in xnu's cs_blobs.h
        if (algo != HashAlgorithmName.SHA1 && algo != HashAlgorithmName.SHA256 && algo != HashAlgorithmName.SHA384)
        {
            digest = null;
            algo = default;
            return false;
        }

        return true;
    }

    void IFormatHandler.CheckSignature(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        ReadOnlySpan<byte> codeDirectory = GetCodeDirectory((MachOContext)context, data);
        SignedCms detachedCms = new SignedCms(new ContentInfo(codeDirectory.ToArray()), true);
        detachedCms.Decode(signedCms.Encode());

        if (detachedCms.SignerInfos.Count == 0)
            throw new CryptographicException("The CMS does not contain a signer.");

        // FCS-001: Mach-O CMS signatures are detached and must verify over this exact embedded CodeDirectory blob.
        detachedCms.CheckSignature(true);

        VerifyCodeDirectoryHashes((MachOContext)context, data, detachedCms.SignerInfos[0]);
    }

    bool IFormatHandler.IsAdHocSigned(IContext context, ReadOnlySpan<byte> data) => IsAdHoc((MachOContext)context, data);

    void IFormatHandler.CheckAdHocSignature(IContext context, ReadOnlySpan<byte> data) => VerifyAdHoc((MachOContext)context, data);

    bool IFormatHandler.ForcesExpirationCheck(IContext context, ReadOnlySpan<byte> data, int signatureIndex) => ForcesExpirationCheck((MachOContext)context, data);

    /// <summary>
    /// The hash of a CodeDirectory, with its own hash type, computed from the file: the special-slot hashes of the blobs that are present and the hashes of the
    /// code pages replace the stored ones, so the hash matches the signed one only when they all match.
    /// </summary>
    private static byte[] ComputeCodeDirectoryHash(MachOContext obj, ReadOnlySpan<byte> data, ReadOnlySpan<byte> cdSpan)
    {
        if (cdSpan.Length < CodeDirectoryHeader.StructSize)
            throw new InvalidDataException("The CodeDirectory is truncated.");

        //Read the CodeDirectory header
        uint hashOff = ReadUInt32BigEndian(cdSpan.Slice(16, 4));
        uint nSpecial = ReadUInt32BigEndian(cdSpan.Slice(24, 4));
        uint nCodeSlots = ReadUInt32BigEndian(cdSpan.Slice(28, 4));
        uint codeLimit32 = ReadUInt32BigEndian(cdSpan.Slice(32, 4));
        byte hashSize = cdSpan[36];
        byte hashType = cdSpan[37];
        byte pageSizeLg2 = cdSpan[39];

        //The CodeDirectory hash is of the entire blob. It consists of:
        //- The CodeDirectory header (static length)
        //- Version dependent headers (dynamic length)
        //- Identifier / team id
        //- Hashes of the special pages
        //- Hashes of the code pages

        if (hashSize == 0 || pageSizeLg2 >= 31)
            throw new InvalidDataException("The CodeDirectory contains invalid hash settings.");

        ulong specialHashesSize = (ulong)nSpecial * hashSize;
        if (hashOff < specialHashesSize || hashOff > cdSpan.Length)
            throw new InvalidDataException("The CodeDirectory contains invalid special hash offsets.");

        int specialHashOffset = checked((int)(hashOff - specialHashesSize));
        if (specialHashOffset < CodeDirectoryHeader.StructSize || (ulong)specialHashOffset + specialHashesSize > (ulong)cdSpan.Length)
            throw new InvalidDataException("The CodeDirectory contains invalid special hash offsets.");

        if (hashOff + ((ulong)nCodeSlots * hashSize) > (ulong)cdSpan.Length)
            throw new InvalidDataException("The CodeDirectory contains invalid code hash offsets.");

        // A page size of 0 is one page of all of the code (codesign --pagesize 0)
        uint pageSize = pageSizeLg2 == 0 ? codeLimit32 : 1u << pageSizeLg2;
        if (codeLimit32 > data.Length || nCodeSlots != (pageSizeLg2 == 0 ? 1 : ((ulong)codeLimit32 + (pageSize - 1)) >> pageSizeLg2))
            throw new InvalidDataException("The CodeDirectory code limit is invalid.");

        //We create two hashers here. One to produce special/code page hashes, and one to consume the hashes which eventually become the CodeDirectory hash.
        HashAlgorithmName hashName = GetHashAlgorithmName(hashType);
        using IncrementalHash hasher = IncrementalHash.CreateHash(hashName);
        using IncrementalHash cdHasher = IncrementalHash.CreateHash(hashName);

        //The signed prefix ends immediately before the special-slot table.
        cdHasher.AppendData(cdSpan[..specialHashOffset]);

        //Then we go through the blobs, find special slots, and hash the content, then add the hash to cdHasher
        for (int i = checked((int)nSpecial); i > 0; i--)
        {
            CsSlot slot = (CsSlot)i;
            ReadOnlySpan<byte> storedHash = cdSpan.Slice(specialHashOffset + ((int)(nSpecial - i) * hashSize), hashSize);

            if (!TryExtractSpecialSlot(obj, data, slot, out ReadOnlySpan<byte> blobSpan))
            {
                // Like SecStaticCode::component, a slot with a hash must have its content. Only the Info.plist and the resource seal, which are files of a bundle, are left
                // to the bundle verification.
                if (slot is not (CsSlot.Info or CsSlot.ResourceDir) && storedHash.ContainsAnyExcept((byte)0))
                    throw new InvalidDataException($"The signature has no content for the signed slot {slot}.");

                cdHasher.AppendData(storedHash);
                continue;
            }

            hasher.AppendData(blobSpan);
            cdHasher.AppendData(hasher.GetHashAndReset().AsSpan(0, hashSize));
        }

        //Now we need to hash the file in <pageSize> chunks up to <codeLimit> and add the hashes to cdHasher
        ulong remaining = codeLimit32;
        int offset = 0;

        for (int slot = 0; slot < nCodeSlots; ++slot)
        {
            ulong thisPage = Math.Min(remaining, pageSize);
            hasher.AppendData(data.Slice(offset, (int)thisPage));
            cdHasher.AppendData(hasher.GetHashAndReset().AsSpan(0, hashSize));

            offset += (int)thisPage;
            remaining -= thisPage;
        }

        return cdHasher.GetHashAndReset();
    }

    internal static MachObjectFormatOptions GetOptions(IFormatOptions? formatOptions) => formatOptions switch
    {
        null => new MachObjectFormatOptions(),
        MachObjectFormatOptions options => options,
        _ => throw new ArgumentException($"Mach-O files take {nameof(MachObjectFormatOptions)}.", nameof(formatOptions))
    };

    /// <summary>The explicit identifier, or the one codesign derives (Signer::prepare and MachORep::recommendedIdentifier in Security). See <see cref="MachObjectFormatOptions.Identifier" />.</summary>
    internal static string ResolveIdentifier(MachObjectFormatOptions options, ReadOnlySpan<byte> file, SignOptions signOptions, string? fileName)
    {
        if (options.Identifier != null)
            return options.Identifier;

        // A kept identifier is used as it is, like an explicit one
        if (options.Preserved?.FirstOrDefault(static x => x?.Identifier != null)?.Identifier is {} preserved)
            return preserved;

        ReadOnlySpan<byte> slice = CodeIdentifier.HostSlice(file);
        string recommended = GetEmbeddedBundleIdentifier(MachOContext.Create(slice), slice)
                             ?? (fileName == null ? null : CodeIdentifier.FromFileName(fileName))
                             ?? throw new InvalidOperationException($"Set {nameof(MachObjectFormatOptions)}.{nameof(MachObjectFormatOptions.Identifier)}: the file has no embedded Info.plist with a CFBundleIdentifier, and no file name was given to derive one from.");

        return CodeIdentifier.Implicit(recommended, options.IdentifierPrefix, signOptions.Certificate == null, file);
    }

    private static string? GetEmbeddedBundleIdentifier(MachOContext context, ReadOnlySpan<byte> data)
    {
        if (GetEmbeddedInfoPlist(context, data) is not {} plist)
            return null;

        Dictionary<string, object> values;

        try
        {
            values = PListSerializer.Deserialize(plist);
        }
        catch (Exception ex) when (ex is XmlException or FormatException)
        {
            throw new InvalidDataException("The embedded Info.plist is invalid.", ex);
        }

        return values.TryGetValue("CFBundleIdentifier", out object? value) ? value as string ?? throw new InvalidDataException("CFBundleIdentifier in the embedded Info.plist is not a string.") : null;
    }

    /// <summary>Signs a slice with CodeDirectories of the given hashes, which a universal file chooses for all its slices together, as codesign does.</summary>
    internal static Signature CreateSliceSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, MachObjectFormatOptions opt, string identifier, Action<CmsSigner>? configureSigner, IReadOnlyList<HashAlgorithmName> hashAlgorithms, PreservedMetadata? preserved)
    {
        MachOContext obj = (MachOContext)context;
        MachSigningInputs inputs = new MachSigningInputs(signOptions, identifier, opt.TeamId, opt.SigningFlags, opt.Requirements, opt.Entitlements)
        {
            Resources = opt.ResourcesPropertyList == null ? default : PListSerializer.Serialize(opt.ResourcesPropertyList),
            Info = opt.InfoPropertyList == null ? GetEmbeddedInfoPlist(obj, data) : PListSerializer.Serialize(opt.InfoPropertyList),
            RuntimeVersion = opt.RuntimeVersion == null ? 0 : MachSigningInputs.EncodeRuntimeVersion(opt.RuntimeVersion),
            LaunchConstraintSelf = opt.LaunchConstraintSelf,
            LaunchConstraintParent = opt.LaunchConstraintParent,
            LaunchConstraintResponsible = opt.LaunchConstraintResponsible,
            LibraryConstraint = opt.LibraryConstraint,
            PageSize = opt.PageSize,
            ForceLibraryEntitlements = opt.ForceLibraryEntitlements
        };

        if (preserved != null)
            inputs = preserved.Apply(inputs, opt.Entitlements != null, opt.Requirements != null, opt.SigningFlags != MachObjectSigningFlags.None, opt.RuntimeVersion != null);

        return CreateSignature(obj, data, signOptions, inputs, configureSigner, hashAlgorithms);
    }

    /// <summary>codesign binds the Info.plist that command line tools embed in __TEXT,__info_plist, when there is no bundle Info.plist (MachORep::infoPlist in Security).</summary>
    private static byte[]? GetEmbeddedInfoPlist(MachOContext context, ReadOnlySpan<byte> data)
    {
        if (context.InfoPlist is not {} infoPlist)
            return null;

        (ulong offset, ulong size) = infoPlist;
        if (offset > (ulong)data.Length || size > (ulong)data.Length - offset)
            throw new InvalidDataException("The __info_plist section is outside the Mach Object file.");

        return data.Slice((int)offset, (int)size).ToArray();
    }

    internal static byte[] BestCdHash(IEnumerable<(HashAlgorithmName Algorithm, byte[] Hash)> directories)
    {
        (HashAlgorithmName _, byte[] hash) = directories.Where(static x => Array.IndexOf(HashPriorities, x.Algorithm) >= 0).MinBy(static x => Array.IndexOf(HashPriorities, x.Algorithm));
        return hash?[..Math.Min(20, hash.Length)] ?? throw new InvalidDataException("The signature has no CodeDirectory with a known hash type.");
    }

    /// <summary>
    /// True for an ad hoc signature: the CodeDirectory has the adhoc flag and there is no CMS, only an empty blob wrapper or no signature slot at all, as the
    /// linker writes it.
    /// </summary>
    internal static bool IsAdHoc(MachOContext context, ReadOnlySpan<byte> data)
    {
        if (!context.IsSigned || !TryExtractSpecialSlot(context, data, CsSlot.CodeDirectory, out ReadOnlySpan<byte> codeDirectory) || codeDirectory.Length < CodeDirectoryHeader.StructSize)
            return false;

        if (!((CdFlags)ReadUInt32BigEndian(codeDirectory[12..])).HasFlag(CdFlags.Adhoc))
            return false;

        return !TryExtractSpecialSlot(context, data, CsSlot.Signature, out ReadOnlySpan<byte> wrapper) || wrapper.Length == BlobWrapper.StructSize;
    }

    /// <summary>
    /// Checks an ad hoc signature, which nothing signs: each CodeDirectory must match the file (its special-slot and page hashes), as codesign checks it. The code
    /// is identified by its CDHash, which is returned.
    /// </summary>
    internal static byte[] VerifyAdHoc(MachOContext context, ReadOnlySpan<byte> data)
    {
        if (!IsAdHoc(context, data))
            throw new CryptographicException("The Mach Object is not signed ad hoc.");

        if ((ulong)context.CodeSignature!.DataOffset + context.CodeSignature.DataSize != (ulong)data.Length)
            throw new InvalidDataException("The Mach Object has data after the code signature.");

        List<(HashAlgorithmName Algorithm, byte[] Hash)> directories = [];

        for (CsSlot slot = CsSlot.CodeDirectory; slot <= CsSlot.AlternateCodeDirectories + 4; slot = slot == CsSlot.CodeDirectory ? CsSlot.AlternateCodeDirectories : slot + 1)
        {
            if (!TryExtractSpecialSlot(context, data, slot, out ReadOnlySpan<byte> directory))
                continue;

            if (directory.Length < CodeDirectoryHeader.StructSize || (CsMagic)ReadUInt32BigEndian(directory) != CsMagic.CodeDirectory)
                throw new CryptographicException($"The CodeDirectory in slot {slot} is invalid.");

            HashAlgorithmName algorithm = GetHashAlgorithmName(directory[37]);
            byte[] hash = CryptographicOperations.HashData(algorithm, directory);
            if (!ComputeCodeDirectoryHash(context, data, directory).AsSpan().SequenceEqual(hash))
                throw new CryptographicException($"The CodeDirectory in slot {slot} does not match the file.");

            directories.Add((algorithm, hash));
        }

        return BestCdHash(directories);
    }

    internal static bool TryGetCdHash(SignedCms signedCms, [NotNullWhen(true)]out byte[]? cdHash)
    {
        cdHash = null;
        if (signedCms.SignerInfos.Count == 0)
            return false;

        CryptographicAttributeObject? attr = signedCms.SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>().FirstOrDefault(a => a.Oid.Value == OidConstants.AppleHashAttrOid);
        if (attr is null)
            return false;

        int best = int.MaxValue;

        foreach (AsnEncodedData value in attr.Values)
        {
            try
            {
                AsnReader seq = new AsnReader(value.RawData, AsnEncodingRules.DER).ReadSequence();
                HashAlgorithmName algorithm = OidHelper.OidToHashAlgorithm(seq.ReadObjectIdentifier());
                byte[] digest = seq.ReadOctetString();

                int rank = Array.IndexOf(HashPriorities, algorithm);

                if (rank >= 0 && rank < best)
                {
                    best = rank;
                    cdHash = digest.AsSpan(0, Math.Min(20, digest.Length)).ToArray();
                }
            }
            catch (Exception ex) when (ex is AsnContentException or NotSupportedException)
            {
                // A hash this cannot read is not a candidate, as codesign does not choose an unknown hash type
            }
        }

        return cdHash != null;
    }

    /// <summary>
    /// The CMS signs the first CodeDirectory only. Alternate CodeDirectories (codesign writes a SHA-256 one beside a SHA-1 one) are bound by the signed attributes:
    /// the cdhashes plist (1.2.840.113635.100.9.1) lists the hash of every CodeDirectory, truncated to 20 bytes, in slot order, and the hash agility attribute
    /// (1.2.840.113635.100.9.2) holds full hashes by algorithm. Like SecStaticCode::validateDirectory, each CodeDirectory must hash to what they say, computed
    /// from the file, so a changed alternate, or one added or taken away, fails.
    /// </summary>
    private static void VerifyCodeDirectoryHashes(MachOContext context, ReadOnlySpan<byte> data, SignerInfo signer)
    {
        List<(HashAlgorithmName Algorithm, byte[] Hash)> directories = [];

        for (CsSlot slot = CsSlot.CodeDirectory; slot <= CsSlot.AlternateCodeDirectories + 4; slot = slot == CsSlot.CodeDirectory ? CsSlot.AlternateCodeDirectories : slot + 1)
        {
            if (!TryExtractSpecialSlot(context, data, slot, out ReadOnlySpan<byte> directory))
                continue;

            if (directory.Length < CodeDirectoryHeader.StructSize || (CsMagic)ReadUInt32BigEndian(directory) != CsMagic.CodeDirectory)
                throw new CryptographicException($"The CodeDirectory in slot {slot} is invalid.");

            // The CDHash is the hash of the stored blob. An alternate's stored special-slot and page hashes must also be the ones the file gives; the integrity
            // check compares those of the first CodeDirectory.
            HashAlgorithmName algorithm = GetHashAlgorithmName(directory[37]);
            byte[] hash = CryptographicOperations.HashData(algorithm, directory);
            if (slot != CsSlot.CodeDirectory && !ComputeCodeDirectoryHash(context, data, directory).AsSpan().SequenceEqual(hash))
                throw new CryptographicException($"The CodeDirectory in slot {slot} does not match the file.");

            directories.Add((algorithm, hash));
        }

        // A lone CodeDirectory is bound by the CMS, which signs it, and by the hash attribute that the integrity check compares. More than one needs the signed
        // list, and a list must name exactly the CodeDirectories there are, so one taken away fails too.
        List<byte[]>? listed = ReadCdHashesPList(signer);

        if (listed == null)
        {
            if (directories.Count > 1)
                throw new CryptographicException("The signature has alternate CodeDirectories, but no signed list of their hashes.");

            return;
        }

        if (listed.Count != directories.Count)
            throw new CryptographicException($"The signature lists {listed.Count} CodeDirectory hashes, but the file has {directories.Count} CodeDirectories.");

        for (int i = 0; i < listed.Count; i++)
        {
            byte[] hash = directories[i].Hash;
            if (!listed[i].AsSpan().SequenceEqual(hash.AsSpan(0, Math.Min(20, hash.Length))))
                throw new CryptographicException($"CodeDirectory {i} does not match its signed hash.");
        }

        if (directories.Count < 2)
            return;

        foreach ((HashAlgorithmName algorithm, byte[] hash) in ReadHashAgility(signer))
        {
            if (!directories.Exists(x => x.Algorithm == algorithm && x.Hash.AsSpan().SequenceEqual(hash)))
                throw new CryptographicException($"No CodeDirectory matches the signed {algorithm.Name} hash.");
        }
    }

    private static List<byte[]>? ReadCdHashesPList(SignerInfo signer)
    {
        CryptographicAttributeObject? attribute = signer.SignedAttributes.Cast<CryptographicAttributeObject>().FirstOrDefault(a => a.Oid.Value == OidConstants.ApplePListAttrOid);
        if (attribute == null)
            return null;

        if (attribute.Values.Count != 1)
            throw new CryptographicException("The cdhashes attribute must have one value.");

        try
        {
            byte[] xml = AsnDecoder.ReadOctetString(attribute.Values[0].RawData, AsnEncodingRules.DER, out int consumed);
            if (consumed != attribute.Values[0].RawData.Length)
                throw new CryptographicException("The cdhashes attribute has trailing data.");

            if (!PListSerializer.Deserialize(xml).TryGetValue("cdhashes", out object? value) || value is not IEnumerable<object> items)
                throw new CryptographicException("The cdhashes attribute has no cdhashes array.");

            return [.. items.Select(x => x as byte[] ?? throw new CryptographicException("The cdhashes array holds something other than data."))];
        }
        catch (Exception ex) when (ex is AsnContentException or InvalidDataException or XmlException or FormatException)
        {
            throw new CryptographicException("The cdhashes attribute is invalid.", ex);
        }
    }

    private static List<(HashAlgorithmName Algorithm, byte[] Hash)> ReadHashAgility(SignerInfo signer)
    {
        List<(HashAlgorithmName, byte[])> hashes = [];

        foreach (CryptographicAttributeObject attribute in signer.SignedAttributes.Cast<CryptographicAttributeObject>().Where(a => a.Oid.Value == OidConstants.AppleHashAttrOid))
        {
            foreach (AsnEncodedData value in attribute.Values)
            {
                try
                {
                    AsnReader reader = new AsnReader(value.RawData, AsnEncodingRules.DER);
                    AsnReader sequence = reader.ReadSequence();
                    reader.ThrowIfNotEmpty();
                    HashAlgorithmName algorithm = OidHelper.OidToHashAlgorithm(sequence.ReadObjectIdentifier());
                    hashes.Add((algorithm, sequence.ReadOctetString()));
                    sequence.ThrowIfNotEmpty();
                }
                catch (Exception ex) when (ex is AsnContentException or NotSupportedException)
                {
                    throw new CryptographicException("The CodeDirectory hash attribute is invalid.", ex);
                }
            }
        }

        return hashes;
    }

    internal static bool ForcesExpirationCheck(MachOContext context, ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> codeDirectory = GetCodeDirectory(context, data);
        return codeDirectory.Length >= CodeDirectoryHeader.StructSize && ((CdFlags)ReadUInt32BigEndian(codeDirectory[12..])).HasFlag(CdFlags.CheckExpiration);
    }

    internal static bool TryExtractSpecialSlot(MachOContext context, ReadOnlySpan<byte> data, CsSlot slot, out ReadOnlySpan<byte> blob)
    {
        try
        {
            blob = GetEmbeddedBlob(context, data, slot);
            return true;
        }
        catch (InvalidOperationException)
        {
            blob = ReadOnlySpan<byte>.Empty;
            return false;
        }
    }

    private static ReadOnlySpan<byte> GetCodeDirectory(MachOContext context, ReadOnlySpan<byte> data)
    {
        if (!TryExtractSpecialSlot(context, data, CsSlot.CodeDirectory, out ReadOnlySpan<byte> codeDirectory))
            throw new InvalidDataException("The Mach-O signature does not contain a CodeDirectory.");

        return codeDirectory;
    }

    internal static bool VerifySpecialSlot(MachOContext context, ReadOnlySpan<byte> data, CsSlot slot, ReadOnlySpan<byte> value)
    {
        ReadOnlySpan<byte> codeDirectory = GetCodeDirectory(context, data);
        if (codeDirectory.Length < CodeDirectoryHeader.StructSize)
            throw new InvalidDataException("The CodeDirectory is truncated.");

        uint hashOffset = ReadUInt32BigEndian(codeDirectory[16..]);
        uint specialSlotCount = ReadUInt32BigEndian(codeDirectory[24..]);
        byte hashSize = codeDirectory[36];
        byte hashType = codeDirectory[37];
        uint slotIndex = (uint)slot;

        if (slotIndex == 0 || slotIndex > specialSlotCount || hashSize == 0 || hashOffset < slotIndex * hashSize)
            return false;

        int slotOffset = checked((int)(hashOffset - (slotIndex * hashSize)));
        if (slotOffset > codeDirectory.Length - hashSize)
            throw new InvalidDataException("The CodeDirectory special-slot hashes are truncated.");

        using IncrementalHash hasher = IncrementalHash.CreateHash(GetHashAlgorithmName(hashType));
        hasher.AppendData(value);
        byte[] actualHash = hasher.GetHashAndReset();

        // FCS-003: External special-slot inputs are accepted only when their bytes reproduce the stored CodeDirectory hash.
        return codeDirectory.Slice(slotOffset, hashSize).SequenceEqual(actualHash.AsSpan(0, hashSize));
    }

    private static ReadOnlySpan<byte> GetEmbeddedBlob(MachOContext context, ReadOnlySpan<byte> data, CsSlot slot)
    {
        if (context.CodeSignature == null)
            throw new InvalidOperationException("The Mach Object is not signed.");

        ulong offset = context.CodeSignature.DataOffset;
        ulong size = context.CodeSignature.DataSize;
        if (offset > (ulong)data.Length || size > (ulong)data.Length - offset || size < SuperBlobHeader.StructSize)
            throw new InvalidDataException("The code signature superblob is truncated.");

        ReadOnlySpan<byte> superBlob = data.Slice((int)offset, (int)size);
        SuperBlobHeader header = SuperBlobHeader.Read(superBlob);
        if (header.Magic != CsMagic.EmbeddedSignature || header.Length > superBlob.Length || header.Length < SuperBlobHeader.StructSize)
            throw new InvalidDataException("The code signature superblob is invalid.");

        ulong indexLength = (ulong)header.Count * BlobIndex.StructSize;
        if (indexLength > header.Length - SuperBlobHeader.StructSize)
            throw new InvalidDataException("The code signature blob index is truncated.");

        superBlob = superBlob[..(int)header.Length];

        for (int i = 0; i < header.Count; i++)
        {
            BlobIndex index = BlobIndex.Read(superBlob[(SuperBlobHeader.StructSize + (i * BlobIndex.StructSize))..]);
            if (index.Type != slot)
                continue;

            if (index.Offset > superBlob.Length || (ulong)index.Offset + BlobWrapper.StructSize > (ulong)superBlob.Length)
                throw new InvalidDataException("The code signature blob is truncated.");

            ReadOnlySpan<byte> candidate = superBlob[(int)index.Offset..];
            BlobWrapper blobHeader = BlobWrapper.Read(candidate);
            if (blobHeader.Length < BlobWrapper.StructSize || blobHeader.Length > candidate.Length)
                throw new InvalidDataException("The code signature blob is truncated.");

            if (slot == CsSlot.CodeDirectory && blobHeader.Type != CsMagic.CodeDirectory)
                throw new InvalidDataException("The CodeDirectory blob has invalid magic.");

            return candidate[..(int)blobHeader.Length];
        }

        throw new InvalidOperationException($"The Mach-O signature does not contain slot {slot}.");
    }

    internal static Signature CreateSignature(MachOContext context, ReadOnlySpan<byte> data, SignOptions signOptions, MachSigningInputs inputs, Action<CmsSigner>? configureSigner, IReadOnlyList<HashAlgorithmName> hashAlgorithms)
    {
        CodeDirectoryBuilder.MachObjectInfo info = CodeDirectoryBuilder.Build(context, data, hashAlgorithms, inputs, out (HashAlgorithmName Algorithm, byte[] Blob, byte[] Hash)[] directories);
        SignedCms? signed = signOptions.Certificate == null ? null : MachCmsSigner.Sign(signOptions, directories, configureSigner);
        return new Signature(signed, info);
    }

    internal static HashAlgorithmName GetHashAlgorithmName(byte hashType) => hashType switch
    {
        1 => HashAlgorithmName.SHA1,
        2 => HashAlgorithmName.SHA256,
        4 => HashAlgorithmName.SHA384,
        _ => throw new NotSupportedException($"Unsupported hash algorithm: {hashType}")
    };
}