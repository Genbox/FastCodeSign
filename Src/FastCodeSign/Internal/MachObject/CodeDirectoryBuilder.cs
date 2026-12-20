using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Internal.MachObject.Headers;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using static Genbox.FastCodeSign.Internal.MachObject.MachBinaryPrimitives;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class CodeDirectoryBuilder
{
    private const int CmsSizeEst = 18_000;
    internal const int PageSize = 4096;

    /// <summary>
    /// The CodeDirectory hashes codesign writes. With --digest-algorithm, that one. Without it (MachORep::prepareForSigning), a SHA-1 CodeDirectory and an alternate
    /// SHA-256 one when any architecture targets a system that does not know SHA-256 CodeDirectories for certain, and otherwise SHA-256 alone.
    /// </summary>
    internal static HashAlgorithmName[] ChooseHashAlgorithms(SignOptions signOptions, IEnumerable<MachOContext> slices)
    {
        if (signOptions.HasHashAlgorithm)
            return [signOptions.HashAlgorithm];

        foreach (MachOContext slice in slices)
        {
            uint limit = slice.Deployment.Platform switch
            {
                1 => 0x000A0B04, // macOS 10.11.4 had the first proper SHA-256 support
                2 or 3 => 0x000B0000, // iOS 11 and tvOS 11
                4 => 0x000C0000, // watchOS 12 (watchOS 26) prefers SHA-256 over SHA-1
                _ => 0 // Other platforms, and code without a version, are taken to know SHA-256
            };

            if (slice.Deployment.MinVersion < limit)
                return [HashAlgorithmName.SHA1, HashAlgorithmName.SHA256];
        }

        return [HashAlgorithmName.SHA256];
    }

    /// <summary>Builds a CodeDirectory for each hash algorithm: the first in slot 0, the others in the alternate CodeDirectory slots.</summary>
    internal static MachObjectInfo Build(MachOContext context, ReadOnlySpan<byte> data, IReadOnlyList<HashAlgorithmName> hashAlgorithms, MachSigningInputs inputs, out (HashAlgorithmName Algorithm, byte[] Blob, byte[] Hash)[] directories)
    {
        string identifier = inputs.Identifier;
        string? teamId = inputs.TeamId;
        int pageSize = inputs.PageSize;
        ExecSegFlags segFlags = inputs.SegmentFlags;

        //Build the SuperBlob
        SortedList<CsSlot, ReadOnlyMemory<byte>> blobs = new SortedList<CsSlot, ReadOnlyMemory<byte>>();

        if (!inputs.RequirementBytes.IsEmpty)
            blobs.Add(CsSlot.Requirements, inputs.RequirementBytes);

        // Entitlements belong to the main executable of a process, so codesign leaves them out of libraries, bundles and other file types, unless it is told to keep them
        bool isExecutable = context.MachHeader.FileType == MachFileType.Execute;
        bool hasEntitlements = isExecutable || inputs.ForceLibraryEntitlements;

        if (hasEntitlements && !inputs.EntitlementsDer.IsEmpty)
            blobs.Add(CsSlot.EntitlementsDer, inputs.EntitlementsDer);

        if (hasEntitlements && !inputs.EntitlementsXml.IsEmpty)
            blobs.Add(CsSlot.Entitlements, inputs.EntitlementsXml);

        // Unlike entitlements, codesign embeds constraints in every file type
        if (inputs.LaunchConstraintSelf != null)
            blobs.Add(CsSlot.LaunchConstraintSelf, inputs.LaunchConstraintSelf.Blob);

        if (inputs.LaunchConstraintParent != null)
            blobs.Add(CsSlot.LaunchConstraintParent, inputs.LaunchConstraintParent.Blob);

        if (inputs.LaunchConstraintResponsible != null)
            blobs.Add(CsSlot.LaunchConstraintResponsible, inputs.LaunchConstraintResponsible.Blob);

        if (inputs.LibraryConstraint != null)
            blobs.Add(CsSlot.LibraryConstraint, inputs.LibraryConstraint.Blob);

        SortedList<CsSlot, ReadOnlyMemory<byte>> specialSlots = new SortedList<CsSlot, ReadOnlyMemory<byte>>(blobs);
        if (!inputs.Resources.IsEmpty)
            specialSlots.Add(CsSlot.ResourceDir, inputs.Resources);

        if (!inputs.Info.IsEmpty)
            specialSlots.Add(CsSlot.Info, inputs.Info);

        // FCS-002: Info.plist and CodeResources are external special-slot inputs, not embedded SuperBlob payloads.
        int maxSlot = specialSlots.Count == 0 ? 0 : specialSlots.Max(x => (int)x.Key);

        // The signature is appended after __LINKEDIT, so __LINKEDIT must cover the end of the file. Apple's cctools (codesign_allocate) rejects such files too.
        if (context.LinkEdit.FileOffset > ulong.MaxValue - context.LinkEdit.FileSize || context.LinkEdit.FileOffset + context.LinkEdit.FileSize != (ulong)data.Length)
            throw new InvalidDataException("The __LINKEDIT segment must end at the end of the Mach Object file.");

        ulong linkEditEnd = context.LinkEdit.FileOffset + context.LinkEdit.FileSize;

        // Apple's codesign sets the main binary flag only for MH_EXECUTE, and the entitlement-derived exec segment flags where it embeds entitlements (see signer.cpp in Security)
        if (!isExecutable)
            segFlags = hasEntitlements ? segFlags & ~ExecSegFlags.MainBinary : ExecSegFlags.None;

        // codesign gives the executable segment (__TEXT) only to code that names its platform (MachORep::needsExecSeg in Security)
        (ulong Base, ulong Limit) execSegment = context.Deployment.Platform != 0 ? (context.Text.FileOffset, context.Text.FileSize) : (0, 0);

        // codesign writes the lowest version that holds the fields it sets (CodeDirectory::Builder::build in Security): 0x20500 for the hardened runtime with an
        // SDK version, whose runtime field tells the system which hardened runtime rules apply, 0x20400 for an executable segment, 0x20200 for a team, and
        // 0x20100 otherwise, which a 32-bit file without a deployment target gets. (0x20300 is for code over 4 GiB, which a Mach-O file here cannot be.)
        Supports version;
        uint runtimeVersion = inputs.RuntimeVersion != 0 ? inputs.RuntimeVersion : context.SdkVersion;
        if (inputs.DirectoryFlags.HasFlag(CdFlags.Runtime) && runtimeVersion != 0)
            version = Supports.SupportsPreEncrypt;
        else if (execSegment.Limit > 0)
            version = Supports.SupportsExecSegment;
        else if (!string.IsNullOrEmpty(teamId))
            version = Supports.SupportsTeamId;
        else
            version = Supports.SupportsScatter;

        ulong codeLimit = Align(linkEditEnd, 16); // Start of SuperBlob (16 byte aligned)
        if (hashAlgorithms.Count is 0 or > 6)
            throw new ArgumentOutOfRangeException(nameof(hashAlgorithms), "A signature holds one to six CodeDirectories.");

        // The sizes of all CodeDirectories are needed for the reserved space, which the headers hold, before any is hashed
        byte[][] cdBlobs = new byte[hashAlgorithms.Count][];

        for (int i = 0; i < cdBlobs.Length; i++)
        {
            cdBlobs[i] = new byte[GetCodeDirectorySize(version, hashAlgorithms[i], identifier, teamId, codeLimit, maxSlot, pageSize, out _, out _, out _)];
            blobs.Add(i == 0 ? CsSlot.CodeDirectory : (CsSlot)((uint)CsSlot.AlternateCodeDirectories + (uint)(i - 1)), cdBlobs[i]);
        }

        // The space codesign reserves, so the header fields that hold it (and the code page they are in) are the same. SuperBlob::Maker::size in Security counts
        // the SuperBlob header, an index entry per blob, the other blobs, each CodeDirectory at the size the builder estimates for version 0x20500 whatever
        // version it writes, and the CMS at 18,000 bytes without a blob header, aligned to 16 bytes
        int estimatedDirectories = hashAlgorithms.Sum(x => GetCodeDirectorySize(Supports.SupportsPreEncrypt, x, identifier, teamId, codeLimit, maxSlot, pageSize, out _, out _, out _));
        uint sbSize = Align((uint)(((SuperBlobHeader.StructSize
                                     + (BlobIndex.StructSize * (blobs.Count + 1))
                                     + blobs.Sum(x => x.Value.Length)) - cdBlobs.Sum(x => x.Length)) + estimatedDirectories
                                                                                                     + CmsSizeEst), 16);

        //We need to update the header etc. before adding the CodeDirectory as it calculates page hashes, and they otherwise won't be correct.
        //Create a temporary storage for patching the header (paged aligned to make things easier down the road)

        //The length is headerSize + sizeOfCommands + loadCommandHeaderSize + codeSignatureHeaderSize
        uint headerLength = (uint)((context.Is64Bit ? 32 : 28) + context.MachHeader.SizeOfCommands + LoadCommandHeader.StructSize + CodeSignatureHeader.StructSize);
        if (headerLength > (ulong)data.Length)
            throw new InvalidDataException("The Mach Object does not have enough header padding for a code signature load command.");

        byte[] patch = new byte[Align(headerLength, PageSize)];
        data[..Math.Min(patch.Length, data.Length)].CopyTo(patch); //Bytes after the end of the file are the zero padding up to codeLimit
        data = data[Math.Min(patch.Length, data.Length)..]; //Advance data by the page size

        int padLen = checked((int)(codeLimit - linkEditEnd));
        WriteHeaders(patch, context, codeLimit, padLen, sbSize);

        directories = new (HashAlgorithmName, byte[], byte[])[cdBlobs.Length];

        for (int i = 0; i < cdBlobs.Length; i++)
        {
            HashAlgorithmName hashAlgo = hashAlgorithms[i];
            byte[] cdBlob = cdBlobs[i];
            int cdSize = GetCodeDirectorySize(version, hashAlgo, identifier, teamId, codeLimit, maxSlot, pageSize, out int idOffset, out int teamIdOffset, out int hashesOffset);
            Span<byte> cdSpan = cdBlob.AsSpan();
            WriteCodeDirectoryHeader(ref cdSpan, version, runtimeVersion, identifier, teamId, hashAlgo, maxSlot, codeLimit, pageSize, execSegment, inputs.DirectoryFlags, segFlags, cdSize, idOffset, teamIdOffset, hashesOffset);

            using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgo);
            byte hashSize = hashAlgo.GetSize();

            HashSpecialSlots(ref cdSpan, specialSlots, maxSlot, hasher, hashSize);

            HashCodeSlots(cdSpan, patch, data, codeLimit, pageSize, hasher, hashSize);

            hasher.AppendData(cdBlob);
            directories[i] = (hashAlgo, cdBlob, hasher.GetHashAndReset());
        }

        return new MachObjectInfo
        {
            CdHash = MachObjectFormatHandler.BestCdHash(directories.Select(static x => (x.Algorithm, x.Hash))),
            CdHashes = [.. directories.Select(static x => x.Hash[..20])],
            SuperBlockSize = sbSize,
            CodeLimit = codeLimit,
            PaddingLength = padLen,
            Blobs = blobs
        };
    }

    internal static void WriteHeaders(Span<byte> span, MachOContext obj, ulong codeLimit, int padLength, uint sbSize)
    {
        bool le = obj.IsLittleEndian;

        // We need to insert the new load command right after the header
        int headerSize = obj.Is64Bit ? 32 : 28;
        int headerEnd = headerSize + (int)obj.MachHeader.SizeOfCommands;
        const int commandSize = LoadCommandHeader.StructSize + CodeSignatureHeader.StructSize;

        if (headerEnd > span.Length - commandSize)
            throw new InvalidDataException("The Mach Object does not have enough header padding for a code signature load command.");

        foreach (byte value in span.Slice(headerEnd, commandSize))
        {
            if (value != 0)
                throw new InvalidDataException("The Mach Object does not have enough header padding for a code signature load command.");
        }

        // Bump counts in the mach object header
        WriteU32(span[16..], obj.MachHeader.NumberOfCommands + 1, le);
        WriteU32(span[20..], obj.MachHeader.SizeOfCommands + commandSize, le);

        //Write CodeSignature
        WriteU32(span[(headerEnd + 0)..], (uint)LoadCommandType.CODE_SIGNATURE, le);
        WriteU32(span[(headerEnd + 4)..], commandSize, le);
        WriteU32(span[(headerEnd + 8)..], (uint)codeLimit, le); //Offset
        WriteU32(span[(headerEnd + 12)..], sbSize, le); //Length

        //Update LinkEdit header with new size
        ulong newLinkEditSize = obj.LinkEdit.FileSize + (uint)padLength + sbSize;

        if (obj.Is64Bit)
        {
            WriteU64(span[(obj.LinkEdit.Offset + 32)..], Align(newLinkEditSize, 16384), le); // vmsize
            WriteU64(span[(obj.LinkEdit.Offset + 48)..], newLinkEditSize, le); // filesize
        }
        else
        {
            WriteU32(span[(obj.LinkEdit.Offset + 28)..], checked((uint)Align(newLinkEditSize, 16384)), le); // vmsize
            WriteU32(span[(obj.LinkEdit.Offset + 36)..], checked((uint)newLinkEditSize), le); // filesize
        }
    }

    private static void WriteCodeDirectoryHeader(ref Span<byte> span, Supports version, uint runtimeVersion, string identifier, string? teamId, HashAlgorithmName hashAlgorithm, int maxSlot, ulong codeLimit, int pageSize, (ulong Base, ulong Limit) execSegment, CdFlags codeDirectoryFlags, ExecSegFlags segmentFlags, int cdSize, int idOffset, int teamIdOffset, int hashesOffset)
    {
        //The first header is the code directory header. It contains the size of the rest of the header.
        CodeDirectoryHeader header = new CodeDirectoryHeader
        {
            Magic = CsMagic.CodeDirectory,
            Length = (uint)cdSize,
            Version = version,
            Flags = codeDirectoryFlags,
            HashOffset = (uint)hashesOffset,
            IdentOffset = (uint)idOffset,
            nSpecialSlots = (uint)maxSlot,
            nCodeSlots = CodeSlotCount(codeLimit, pageSize),
            CodeLimit = (uint)codeLimit, // 32bit truncated code limit
            HashSize = hashAlgorithm.GetSize(),
            HashType = GetHashType(hashAlgorithm),
            Platform = 0,
            PageSize = pageSize == 0 ? (byte)0 : (byte)int.Log2(pageSize),
            Spare2 = 0
        };

        header.Write(span);
        span = span[CodeDirectoryHeader.StructSize..];

        if (version >= Supports.SupportsScatter)
        {
            ScatterHeader scatterHeader = new ScatterHeader { ScatterOffset = 0 };
            scatterHeader.Write(span);
            span = span[ScatterHeader.StructSize..];
        }

        if (version >= Supports.SupportsTeamId)
        {
            TeamIdHeader teamIdHeader = new TeamIdHeader { TeamOffset = (uint)teamIdOffset };
            teamIdHeader.Write(span);
            span = span[TeamIdHeader.StructSize..];
        }

        if (version >= Supports.SupportsCodeLimit64)
        {
            //Note: For some reason, CodeSign sets this to 0, so I do too.
            CodeLimit64Header codeLimit64Header = new CodeLimit64Header { Spare3 = 0, CodeLimit64 = 0 }; // The full 64bit code limit
            codeLimit64Header.Write(span);
            span = span[CodeLimit64Header.StructSize..];
        }

        if (version >= Supports.SupportsExecSegment)
        {
            ExecSegmentHeader execSegmentHeader = new ExecSegmentHeader { ExecSegBase = execSegment.Base, ExecSegLimit = execSegment.Limit, ExecSegFlags = segmentFlags };
            execSegmentHeader.Write(span);
            span = span[ExecSegmentHeader.StructSize..];
        }

        if (version >= Supports.SupportsPreEncrypt)
        {
            RuntimeHeader runtimeHeader = new RuntimeHeader { Runtime = runtimeVersion, PreEncryptOffset = 0 };
            runtimeHeader.Write(span);
            span = span[RuntimeHeader.StructSize..];
        }

        //Now we have written the fixed length headers. It is time to write the variable length strings.

        //Write identifier first
        byte[] idBytes = Encoding.UTF8.GetBytes(identifier);
        idBytes.CopyTo(span);
        span = span[(idBytes.Length + 1)..]; //+1 for null byte

        //Then write the team id (if any)
        if (version >= Supports.SupportsTeamId && !string.IsNullOrEmpty(teamId)) //Must match GetCodeDirectorySize. An empty team id is omitted, like Apple's CodeDirectory builder does.
        {
            byte[] teamIdBytes = Encoding.UTF8.GetBytes(teamId);
            teamIdBytes.CopyTo(span);
            span = span[(teamIdBytes.Length + 1)..]; //+1 for null byte
        }
    }

    private static void HashSpecialSlots(ref Span<byte> span, SortedList<CsSlot, ReadOnlyMemory<byte>> blobs, int maxSlot, IncrementalHash hasher, byte hashSize)
    {
        //Write each of the special slots hashes
        for (int i = maxSlot; i > 0; i--)
        {
            if (!blobs.ContainsKey((CsSlot)i))
            {
                //Apple make space for the missing special hashes by default
                span = span[hashSize..];
                continue;
            }

            hasher.AppendData(blobs[(CsSlot)i].Span);
            hasher.GetHashAndReset().AsSpan(0, hashSize).CopyTo(span);
            span = span[hashSize..];
        }
    }

    /// <summary>
    /// Hashes the code: the patched header pages, the rest of the file and the zero padding up to <paramref name="codeLimit" />, in pages of <paramref name="pageSize" />.
    /// A page size of 0 is one page of all of the code, as codesign --pagesize 0 makes.
    /// </summary>
    private static void HashCodeSlots(Span<byte> span, ReadOnlySpan<byte> patch, ReadOnlySpan<byte> rest, ulong codeLimit, int pageSize, IncrementalHash hasher, int hashSize)
    {
        patch = patch[..(int)Math.Min((ulong)patch.Length, codeLimit)];
        ReadOnlySpan<byte> padding = stackalloc byte[checked((int)(codeLimit - (ulong)patch.Length - (ulong)rest.Length))];
        ulong page = pageSize == 0 ? codeLimit : (ulong)pageSize;

        for (ulong start = 0; start < codeLimit; start += page)
        {
            ulong end = Math.Min(start + page, codeLimit);
            AppendRange(hasher, patch, 0, start, end);
            AppendRange(hasher, rest, (ulong)patch.Length, start, end);
            AppendRange(hasher, padding, (ulong)patch.Length + (ulong)rest.Length, start, end);
            hasher.GetHashAndReset().AsSpan(0, hashSize).CopyTo(span);
            span = span[hashSize..];
        }
    }

    /// <summary>Hashes the part of <paramref name="segment" />, which starts at <paramref name="segmentStart" /> in the code, that lies within start and end.</summary>
    private static void AppendRange(IncrementalHash hasher, ReadOnlySpan<byte> segment, ulong segmentStart, ulong start, ulong end)
    {
        ulong low = Math.Max(start, segmentStart);
        ulong high = Math.Min(end, segmentStart + (ulong)segment.Length);
        if (high > low)
            hasher.AppendData(segment[(int)(low - segmentStart)..(int)(high - segmentStart)]);
    }

    internal static uint CodeSlotCount(ulong codeLimit, int pageSize) => pageSize == 0 ? 1 : checked((uint)(((codeLimit + (ulong)pageSize) - 1) / (ulong)pageSize));

    private static int GetCodeDirectorySize(Supports version, HashAlgorithmName hashAlgorithm, string identifier, string? teamId, ulong codeLimit, int specialSlotCount, int pageSize, out int idOffset, out int teamIdOffset, out int hashesOffset)
    {
        //Static sizes
        int cdSize = CodeDirectoryHeader.StructSize;
        if (version >= Supports.SupportsScatter)
            cdSize += ScatterHeader.StructSize;

        if (version >= Supports.SupportsTeamId)
            cdSize += TeamIdHeader.StructSize;

        if (version >= Supports.SupportsCodeLimit64)
            cdSize += CodeLimit64Header.StructSize;

        if (version >= Supports.SupportsExecSegment)
            cdSize += ExecSegmentHeader.StructSize;

        if (version >= Supports.SupportsPreEncrypt)
            cdSize += RuntimeHeader.StructSize;

        idOffset = cdSize; //Save the offset for the team id

        //Identifier
        cdSize += Encoding.UTF8.GetByteCount(identifier) + 1; //+1 for null byte

        //TeamId
        if (version >= Supports.SupportsTeamId && !string.IsNullOrEmpty(teamId))
        {
            teamIdOffset = cdSize; //Save the offset right after the identifier
            cdSize += Encoding.UTF8.GetByteCount(teamId) + 1;
        }
        else
            teamIdOffset = 0;

        //Calculate the number of code slots. We need to round up to the next page size.
        byte hashSize = hashAlgorithm.GetSize();
        cdSize += specialSlotCount * hashSize; //Special slot hashes

        hashesOffset = cdSize; //Hashes go after the special hashes

        cdSize += checked((int)CodeSlotCount(codeLimit, pageSize) * hashSize); //Code page hashes

        return cdSize;
    }

    internal static byte GetHashType(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => 1,
        "SHA256" => 2,
        "SHA384" => 4,
        _ => throw new NotSupportedException($"Unsupported hash algorithm: {hash.Name}")
    };

    internal sealed class MachObjectInfo
    {
        public required uint SuperBlockSize { get; init; }
        public required ulong CodeLimit { get; init; }
        public required int PaddingLength { get; init; }
        public required SortedList<CsSlot, ReadOnlyMemory<byte>> Blobs { get; init; }

        /// <summary>The CDHash: the hash of the strongest CodeDirectory, cut to 20 bytes.</summary>
        public required byte[] CdHash { get; init; }

        /// <summary>The CDHash of each CodeDirectory, in slot order.</summary>
        public required byte[][] CdHashes { get; init; }
    }
}