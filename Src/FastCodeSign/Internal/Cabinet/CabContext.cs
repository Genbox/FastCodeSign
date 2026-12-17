using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal.Cabinet;

/// <summary>
/// The layout of a cabinet (MS-CAB). Authenticode puts a 20-byte record in the per-cabinet reserved area of CFHEADER that points to the PKCS #7 signature, which
/// follows the cabinet data at the end of the file.
/// </summary>
internal sealed class CabContext : IContext
{
    internal const int HeaderSize = 36;
    internal const int SignatureReserveSize = 20;
    private const ushort ReservePresent = 0x0004;
    private const ushort PrevCabinet = 0x0001;
    private const ushort NextCabinet = 0x0002;

    /// <summary>The offset of the reserved area sizes (cbCFHeader, cbCFFolder, cbCFData), when the cabinet has reserved areas.</summary>
    internal const int ReserveHeaderOffset = HeaderSize;

    /// <summary>The offset of the Authenticode record in the per-cabinet reserved area.</summary>
    internal const int SignatureRecordOffset = HeaderSize + 4;

    /// <summary>The offset of what follows the header and its reserved area: the optional cabinet set names, then the CFFOLDER entries.</summary>
    internal required int AfterReserveOffset { get; init; }

    /// <summary>The offset of the first CFFOLDER entry.</summary>
    internal required int FoldersOffset { get; init; }

    internal required ushort FolderCount { get; init; }

    /// <summary>The size of the per-cabinet reserved area (cbCFHeader).</summary>
    internal required ushort HeaderReserve { get; init; }

    /// <summary>The size of the reserved area of each CFFOLDER (cbCFFolder).</summary>
    internal required byte FolderReserve { get; init; }

    /// <summary>The size of the reserved area of each CFDATA (cbCFData), which Windows does not sign.</summary>
    internal required byte DataReserve { get; init; }

    /// <summary>The end of the cabinet data (cbCabinet), where a signature starts.</summary>
    internal required uint CabinetSize { get; init; }

    internal required uint SignatureOffset { get; init; }
    internal required uint SignatureSize { get; init; }

    public required bool IsSigned { get; init; }

    private int FolderSize => 8 + FolderReserve;

    internal static CabContext Create(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize || !data.StartsWith("MSCF"u8))
            throw new InvalidFileException("The file is not a cabinet.");

        uint cabinetSize = ReadUInt32LittleEndian(data[8..]);
        ushort folderCount = ReadUInt16LittleEndian(data[26..]);
        ushort flags = ReadUInt16LittleEndian(data[30..]);

        if (cabinetSize > (uint)data.Length)
            throw new InvalidFileException("The cabinet size is larger than the file.");

        if (cabinetSize < HeaderSize)
            throw new InvalidFileException("The cabinet size is smaller than its header.");

        int offset = HeaderSize;
        ushort headerReserve = 0;
        byte folderReserve = 0;
        byte dataReserve = 0;
        bool signed = false;
        uint signatureOffset = 0;
        uint signatureSize = 0;

        if ((flags & ReservePresent) != 0)
        {
            if (data.Length < HeaderSize + 4)
                throw new InvalidFileException("The cabinet header is truncated.");

            headerReserve = ReadUInt16LittleEndian(data[HeaderSize..]);
            folderReserve = data[HeaderSize + 2];
            dataReserve = data[HeaderSize + 3];
            offset += 4 + headerReserve;

            // The reserved area is part of the cabinet data, which may be followed by a signature
            if (offset > cabinetSize)
                throw new InvalidFileException("The cabinet reserved area is truncated.");

            // The Authenticode record: two reserved bytes, the length of the rest (16), the signature offset and size, and 8 reserved bytes
            if (headerReserve == SignatureReserveSize && ReadUInt32LittleEndian(data[SignatureRecordOffset..]) == 0x0010_0000)
            {
                signatureOffset = ReadUInt32LittleEndian(data[(SignatureRecordOffset + 4)..]);
                signatureSize = ReadUInt32LittleEndian(data[(SignatureRecordOffset + 8)..]);
                signed = signatureSize != 0;

                if (signed && ((ulong)signatureOffset + signatureSize != (ulong)data.Length || signatureOffset != cabinetSize))
                    throw new InvalidFileException("The cabinet signature is not at the end of the cabinet data.");
            }
        }

        int afterReserve = offset;

        // szCabinetPrev and szDiskPrev, then szCabinetNext and szDiskNext, each NUL-terminated
        int names = ((flags & PrevCabinet) != 0 ? 2 : 0) + ((flags & NextCabinet) != 0 ? 2 : 0);
        for (int i = 0; i < names; i++)
        {
            int end = data[offset..(int)cabinetSize].IndexOf((byte)0);
            if (end < 0)
                throw new InvalidFileException("A cabinet set name is not terminated.");

            offset += end + 1;
        }

        if (!signed && cabinetSize != (uint)data.Length)
            throw new InvalidFileException("The cabinet has data after its end.");

        if ((long)offset + ((long)folderCount * (8 + folderReserve)) > cabinetSize)
            throw new InvalidFileException("The cabinet folders are truncated.");

        return new CabContext
        {
            AfterReserveOffset = afterReserve,
            FoldersOffset = offset,
            FolderCount = folderCount,
            HeaderReserve = headerReserve,
            FolderReserve = folderReserve,
            DataReserve = dataReserve,
            CabinetSize = cabinetSize,
            SignatureOffset = signatureOffset,
            SignatureSize = signatureSize,
            IsSigned = signed
        };
    }

    /// <summary>
    /// Lays out the cabinet data for a signature, as Windows does: any per-cabinet reserved area is replaced by the 20-byte Authenticode record, and the offsets
    /// after it move. The record's signature offset and size are left zero, and an existing signature is left out.
    /// </summary>
    internal static byte[] Prepare(CabContext context, ReadOnlySpan<byte> data)
    {
        if (context.DataReserve != 0)
            throw new InvalidDataException("Windows does not sign cabinets with reserved areas in their data blocks.");

        // Windows takes such a reserved area for a signature it cannot replace ("The file needs to be resized. However, there is already a signature present.")
        if (!context.IsSigned && context.HeaderReserve == SignatureReserveSize)
            throw new InvalidDataException("Windows does not sign cabinets with a 20-byte reserved area that holds no signature.");

        return Relayout(context, data, true);
    }

    /// <summary>The cabinet without its signature and the Authenticode record, as before it was signed.</summary>
    internal static byte[] RemoveSignature(CabContext context, ReadOnlySpan<byte> data) => Relayout(context, data, false);

    private static byte[] Relayout(CabContext context, ReadOnlySpan<byte> data, bool signatureRecord)
    {
        // Without the record, the reserved area sizes stay when the folders have reserved areas
        int reserveSize = 4 + SignatureReserveSize;
        if (!signatureRecord)
            reserveSize = context.FolderReserve != 0 ? 4 : 0;
        int newAfterReserve = HeaderSize + reserveSize;

        ReadOnlySpan<byte> rest = data[context.AfterReserveOffset..(int)context.CabinetSize];
        byte[] result = new byte[checked(newAfterReserve + rest.Length)];
        int delta = newAfterReserve - context.AfterReserveOffset;

        data[..HeaderSize].CopyTo(result);
        rest.CopyTo(result.AsSpan(newAfterReserve));

        ushort flags = ReadUInt16LittleEndian(data[30..]);
        WriteUInt16LittleEndian(result.AsSpan(30), (ushort)(reserveSize != 0 ? flags | ReservePresent : flags & ~ReservePresent));
        WriteUInt32LittleEndian(result.AsSpan(8), (uint)result.Length);
        WriteUInt32LittleEndian(result.AsSpan(16), checked((uint)(ReadUInt32LittleEndian(data[16..]) + delta)));

        if (reserveSize != 0)
        {
            WriteUInt16LittleEndian(result.AsSpan(ReserveHeaderOffset), signatureRecord ? (ushort)SignatureReserveSize : (ushort)0);
            result[ReserveHeaderOffset + 2] = context.FolderReserve;
        }

        if (signatureRecord)
            WriteUInt32LittleEndian(result.AsSpan(SignatureRecordOffset), 0x0010_0000);

        // Each CFFOLDER starts with the offset of its first data block
        int folders = context.FoldersOffset + delta;
        for (int i = 0; i < context.FolderCount; i++)
        {
            Span<byte> start = result.AsSpan(folders + (i * context.FolderSize));
            WriteUInt32LittleEndian(start, checked((uint)(ReadUInt32LittleEndian(start) + delta)));
        }

        return result;
    }
}
