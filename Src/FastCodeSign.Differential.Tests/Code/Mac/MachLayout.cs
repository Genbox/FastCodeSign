using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// A minimal Mach-O reader, written apart from FastCodeSign's so the harness does not share its bugs. It finds the slices of a universal file,
/// and in each slice the LC_CODE_SIGNATURE command, the blobs of the embedded signature, the __LINKEDIT segment and an embedded Info.plist.
/// </summary>
internal static class MachLayout
{
    private const uint FatMagic = 0xCAFEBABE;
    private const uint FatMagic64 = 0xCAFEBABF;
    private const uint Magic32 = 0xFEEDFACE;
    private const uint Magic64 = 0xFEEDFACF;
    private const uint LcCodeSignature = 0x1D;
    private const uint LcSegment = 0x1;
    private const uint LcSegment64 = 0x19;

    internal const uint SuperBlobMagic = 0xFADE0CC0;
    internal const uint CodeDirectoryMagic = 0xFADE0C02;
    internal const uint CmsSlot = 0x10000;
    internal const uint MhExecute = 2;

    /// <summary>A slice of the file: the whole file when it is thin.</summary>
    internal sealed record Slice(int Offset, int Size, uint CpuType, uint CpuSubType, uint FileType, int CommandsEnd, Signature? Signature, Segment? LinkEdit, Section? InfoPlist)
    {
        internal string Name => $"{CpuName(CpuType, CpuSubType)}@{Offset}";
    }

    /// <summary>The LC_CODE_SIGNATURE command (its offset in the slice) and the SuperBlob it points to, relative to the slice.</summary>
    internal sealed record Signature(int CommandOffset, int DataOffset, int DataSize, Blob[] Blobs, int SuperBlobLength)
    {
        /// <summary>The offset in the slice of the datasize field, which depends on the space the signer reserved.</summary>
        internal int DataSizeField => CommandOffset + 12;
    }

    internal sealed record Blob(uint Slot, uint Magic, byte[] Data);

    /// <summary>A segment command, with the offset of the command in the slice.</summary>
    internal sealed record Segment(int CommandOffset, bool Is64, ulong FileOffset, ulong FileSize)
    {
        /// <summary>The offsets in the slice of the vmsize and filesize fields, which a signer rewrites, and their width.</summary>
        internal (int VmSize, int FileSize, int Width) SizeFields => Is64 ? (CommandOffset + 32, CommandOffset + 48, 8) : (CommandOffset + 28, CommandOffset + 36, 4);
    }

    internal sealed record Section(int Offset, int Size);

    /// <summary>An entry of the fat header.</summary>
    internal sealed record FatEntry(uint CpuType, uint CpuSubType, long Offset, long Size, uint Align);

    internal static bool IsFat(ReadOnlySpan<byte> data) => data.Length >= 8 && ReadUInt32BigEndian(data) is FatMagic or FatMagic64;

    internal static FatEntry[] ReadFat(ReadOnlySpan<byte> data)
    {
        bool is64 = ReadUInt32BigEndian(data) == FatMagic64;
        int count = checked((int)ReadUInt32BigEndian(data[4..]));
        int entrySize = is64 ? 32 : 20;
        FatEntry[] entries = new FatEntry[count];

        for (int i = 0; i < count; i++)
        {
            ReadOnlySpan<byte> e = data.Slice(8 + (i * entrySize), entrySize);
            entries[i] = is64
                ? new FatEntry(ReadUInt32BigEndian(e), ReadUInt32BigEndian(e[4..]), (long)ReadUInt64BigEndian(e[8..]), (long)ReadUInt64BigEndian(e[16..]), ReadUInt32BigEndian(e[24..]))
                : new FatEntry(ReadUInt32BigEndian(e), ReadUInt32BigEndian(e[4..]), ReadUInt32BigEndian(e[8..]), ReadUInt32BigEndian(e[12..]), ReadUInt32BigEndian(e[16..]));
        }

        return entries;
    }

    /// <summary>The size of the fat header and its entries.</summary>
    internal static int FatHeaderSize(ReadOnlySpan<byte> data) => 8 + (checked((int)ReadUInt32BigEndian(data[4..])) * (ReadUInt32BigEndian(data) == FatMagic64 ? 32 : 20));

    internal static Slice[] Read(byte[] data)
    {
        if (!IsFat(data))
            return [ReadSlice(data, 0, data.Length)];

        return [.. ReadFat(data).Select(x => ReadSlice(data, checked((int)x.Offset), checked((int)x.Size)))];
    }

    private static Slice ReadSlice(byte[] file, int offset, int size)
    {
        ReadOnlySpan<byte> data = file.AsSpan(offset, size);
        uint magic = ReadUInt32LittleEndian(data);
        if (magic is not (Magic32 or Magic64))
            throw new InvalidDataException($"The slice at {offset} is not a little-endian Mach-O file (magic {magic:X8}).");

        bool is64 = magic == Magic64;
        uint cpuType = ReadUInt32LittleEndian(data[4..]);
        uint cpuSubType = ReadUInt32LittleEndian(data[8..]);
        uint fileType = ReadUInt32LittleEndian(data[12..]);
        uint commandCount = ReadUInt32LittleEndian(data[16..]);
        int commandsSize = checked((int)ReadUInt32LittleEndian(data[20..]));
        int position = is64 ? 32 : 28;
        int commandsEnd = position + commandsSize;

        Signature? signature = null;
        Segment? linkEdit = null;
        Section? infoPlist = null;

        for (uint i = 0; i < commandCount; i++)
        {
            uint command = ReadUInt32LittleEndian(data[position..]);
            int commandSize = checked((int)ReadUInt32LittleEndian(data[(position + 4)..]));
            bool segment = command is LcSegment or LcSegment64;
            bool segment64 = command == LcSegment64;
            ReadOnlySpan<byte> segmentName = segment ? data.Slice(position + 8, 16).TrimEnd((byte)0) : [];

            if (command == LcCodeSignature)
            {
                int dataOffset = checked((int)ReadUInt32LittleEndian(data[(position + 8)..]));
                int dataSize = checked((int)ReadUInt32LittleEndian(data[(position + 12)..]));
                signature = ReadSignature(data, position, dataOffset, dataSize);
            }
            else if (segment && segmentName.SequenceEqual("__LINKEDIT"u8))
            {
                ulong fileOffset = segment64 ? ReadUInt64LittleEndian(data[(position + 40)..]) : ReadUInt32LittleEndian(data[(position + 32)..]);
                ulong fileSize = segment64 ? ReadUInt64LittleEndian(data[(position + 48)..]) : ReadUInt32LittleEndian(data[(position + 36)..]);
                linkEdit = new Segment(position, segment64, fileOffset, fileSize);
            }
            else if (segment && segmentName.SequenceEqual("__TEXT"u8))
                infoPlist = FindSection(data, position, segment64, "__info_plist"u8);

            position += commandSize;
        }

        return new Slice(offset, size, cpuType, cpuSubType, fileType, commandsEnd, signature, linkEdit, infoPlist);
    }

    /// <summary>Finds a section of the segment command at <paramref name="position" />.</summary>
    private static Section? FindSection(ReadOnlySpan<byte> data, int position, bool is64, ReadOnlySpan<byte> name)
    {
        int count = checked((int)ReadUInt32LittleEndian(data[(position + (is64 ? 64 : 48))..]));
        int section = position + (is64 ? 72 : 56);
        int sectionSize = is64 ? 80 : 68;

        for (int i = 0; i < count; i++, section += sectionSize)
        {
            if (!data.Slice(section, 16).TrimEnd((byte)0).SequenceEqual(name))
                continue;

            int size = checked((int)(is64 ? ReadUInt64LittleEndian(data[(section + 40)..]) : ReadUInt32LittleEndian(data[(section + 36)..])));
            int fileOffset = checked((int)ReadUInt32LittleEndian(data[(section + (is64 ? 48 : 40))..]));
            return new Section(fileOffset, size);
        }

        return null;
    }

    private static Signature ReadSignature(ReadOnlySpan<byte> data, int commandOffset, int dataOffset, int dataSize)
    {
        ReadOnlySpan<byte> superBlob = data.Slice(dataOffset, dataSize);
        if (ReadUInt32BigEndian(superBlob) != SuperBlobMagic)
            throw new InvalidDataException("The code signature is not a SuperBlob.");

        int length = checked((int)ReadUInt32BigEndian(superBlob[4..]));
        int count = checked((int)ReadUInt32BigEndian(superBlob[8..]));
        Blob[] blobs = new Blob[count];

        for (int i = 0; i < count; i++)
        {
            uint slot = ReadUInt32BigEndian(superBlob[(12 + (i * 8))..]);
            int offset = checked((int)ReadUInt32BigEndian(superBlob[(16 + (i * 8))..]));
            uint magic = ReadUInt32BigEndian(superBlob[offset..]);
            int blobLength = checked((int)ReadUInt32BigEndian(superBlob[(offset + 4)..]));
            blobs[i] = new Blob(slot, magic, superBlob.Slice(offset, blobLength).ToArray());
        }

        return new Signature(commandOffset, dataOffset, dataSize, blobs, length);
    }

    internal static string CpuName(uint cpuType, uint cpuSubType) => (cpuType, cpuSubType & 0xFF) switch
    {
        (0x01000007, _) => "x86_64",
        (0x0100000C, 2) => "arm64e",
        (0x0100000C, _) => "arm64",
        (7, _) => "i386",
        _ => $"cpu{cpuType:X}/{cpuSubType:X}"
    };
}
