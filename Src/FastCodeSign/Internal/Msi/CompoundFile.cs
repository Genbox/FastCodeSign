using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal.Msi;

/// <summary>
/// Reads and writes compound files (MS-CFB), the container of Windows Installer databases. Writing lays out the whole file anew, with its entries in a balanced
/// red-black tree, so a file that went through it holds the same entries and streams, but not the same bytes.
/// </summary>
internal static class CompoundFile
{
    private const int HeaderSize = 512;
    private const int DirectoryEntrySize = 128;
    private const int HeaderDifatCount = 109;
    private const int MiniSectorSize = 64;
    private const uint MiniStreamCutoff = 4096;

    // Storages are read recursively, so deeper nesting could overflow the stack. Installer files nest a few levels at most.
    private const int MaximumDepth = 128;

    private const uint MaxRegularSector = 0xFFFF_FFFA;
    private const uint DifatSector = 0xFFFF_FFFC;
    private const uint FatSector = 0xFFFF_FFFD;
    private const uint EndOfChain = 0xFFFF_FFFE;
    private const uint FreeSector = 0xFFFF_FFFF;
    private const uint NoStream = 0xFFFF_FFFF;
    internal static ReadOnlySpan<byte> Signature => [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

    internal static bool IsCompoundFile(ReadOnlySpan<byte> data) => data.Length >= HeaderSize && data.StartsWith(Signature);

    /// <summary>The major version (3 or 4) of a compound file, which sets its sector size.</summary>
    internal static ushort GetMajorVersion(ReadOnlySpan<byte> data) => ReadUInt16LittleEndian(data[0x1A..]);

    internal static CfbEntry Read(ReadOnlySpan<byte> data)
    {
        if (!IsCompoundFile(data))
            throw new InvalidFileException("The file is not a compound file.");

        ushort major = GetMajorVersion(data);
        ushort sectorShift = ReadUInt16LittleEndian(data[0x1E..]);

        if (!((major == 3 && sectorShift == 9) || (major == 4 && sectorShift == 12)) || ReadUInt16LittleEndian(data[0x1C..]) != 0xFFFE || ReadUInt16LittleEndian(data[0x20..]) != 6)
            throw new InvalidFileException("The compound file header is invalid.");

        int sectorSize = 1 << sectorShift;

        // The header takes the first sector of a version 4 file; the last sector may be cut short
        int headerSpace = Math.Max(HeaderSize, sectorSize);
        if (data.Length < headerSpace)
            throw new InvalidFileException("The compound file is truncated.");

        long sectorCount = (((data.Length - (long)headerSpace) + sectorSize) - 1) / sectorSize;

        Reader reader = new Reader(data, sectorSize, sectorCount);

        // The FAT sectors are listed in the header, then in a chain of DIFAT sectors
        uint fatCount = ReadUInt32LittleEndian(data[0x2C..]);
        if (fatCount > sectorCount)
            throw new InvalidFileException("The compound file FAT is larger than the file.");

        List<uint> fatSectors = new List<uint>((int)fatCount);
        for (int i = 0; i < HeaderDifatCount && fatSectors.Count < fatCount; i++)
            fatSectors.Add(ReadUInt32LittleEndian(data[(0x4C + (i * 4))..]));

        uint difat = ReadUInt32LittleEndian(data[0x44..]);
        int perDifat = (sectorSize / 4) - 1;
        long difatVisited = 0;

        while (fatSectors.Count < fatCount)
        {
            if (difat > MaxRegularSector || ++difatVisited > sectorCount)
                throw new InvalidFileException("The compound file DIFAT is invalid.");

            ReadOnlySpan<byte> sector = reader.Sector(difat);
            for (int i = 0; i < perDifat && fatSectors.Count < fatCount; i++)
                fatSectors.Add(ReadUInt32LittleEndian(sector[(i * 4)..]));

            difat = ReadUInt32LittleEndian(sector[(perDifat * 4)..]);
        }

        uint[] fat = new uint[fatSectors.Count * (sectorSize / 4)];

        for (int i = 0; i < fatSectors.Count; i++)
        {
            ReadOnlySpan<byte> sector = reader.Sector(fatSectors[i]);
            for (int j = 0; j < sectorSize / 4; j++)
                fat[(i * (sectorSize / 4)) + j] = ReadUInt32LittleEndian(sector[(j * 4)..]);
        }

        reader.Fat = fat;
        reader.Major = major;
        reader.Directory = reader.ReadChain(ReadUInt32LittleEndian(data[0x30..]), null);
        if (reader.Directory.Length < DirectoryEntrySize)
            throw new InvalidFileException("The compound file has no root entry.");

        byte[] miniFat = reader.ReadChain(ReadUInt32LittleEndian(data[0x3C..]), null);
        uint[] miniFatEntries = new uint[miniFat.Length / 4];
        for (int i = 0; i < miniFatEntries.Length; i++)
            miniFatEntries[i] = ReadUInt32LittleEndian(miniFat.AsSpan(i * 4));

        reader.MiniFat = miniFatEntries;

        ReadOnlySpan<byte> rootEntry = reader.Directory.AsSpan(0, DirectoryEntrySize);
        if (rootEntry[66] != CfbEntry.RootType)
            throw new InvalidFileException("The first compound file entry is not the root.");

        long miniStreamSize = StreamSize(rootEntry, major);
        reader.MiniStream = miniStreamSize == 0 ? [] : reader.ReadChain(ReadUInt32LittleEndian(rootEntry[116..]), miniStreamSize);

        return reader.ReadEntry(0, 0);
    }

    internal static byte[] Write(CfbEntry root, ushort majorVersion)
    {
        int sectorSize = majorVersion == 4 ? 4096 : 512;
        int perSector = sectorSize / 4;

        // Directory order: the root, then each storage's children depth first
        List<CfbEntry> entries = [];
        Collect(root, entries);

        List<CfbEntry> miniStreams = [.. entries.Where(x => x.Type == CfbEntry.StreamType && x.Data.Length > 0 && x.Data.Length < MiniStreamCutoff)];
        List<CfbEntry> regularStreams = [.. entries.Where(x => x.Type == CfbEntry.StreamType && x.Data.Length >= MiniStreamCutoff)];

        // The mini stream goes last and spans at least two sectors. When Windows checks an installer file for data after its end (ERROR_BAD_FORMAT), it does
        // not count the first sector of each chain, so a file that ends with the first sector of a chain, such as a stream of one sector, fails to verify.
        long miniSectors = Math.Max(miniStreams.Sum(x => Ceiling(x.Data.Length, MiniSectorSize)), (2L * sectorSize) / MiniSectorSize);
        long miniStreamSize = miniSectors * MiniSectorSize;

        long directorySectors = Ceiling((long)entries.Count * DirectoryEntrySize, sectorSize);
        long miniFatSectors = Ceiling(miniSectors * 4, sectorSize);
        long miniStreamSectors = Ceiling(miniStreamSize, sectorSize);
        long regularSectors = regularStreams.Sum(x => Ceiling(x.Data.Length, sectorSize));
        long dataSectors = checked(directorySectors + miniFatSectors + miniStreamSectors + regularSectors);

        // The FAT covers itself and the DIFAT, which lists the FAT sectors that do not fit the header
        long fatSectors = 1;
        long difatSectors;

        while (true)
        {
            difatSectors = fatSectors > HeaderDifatCount ? Ceiling(fatSectors - HeaderDifatCount, perSector - 1) : 0;
            if (fatSectors * perSector >= dataSectors + fatSectors + difatSectors)
                break;

            fatSectors++;
        }

        long totalSectors = checked(fatSectors + difatSectors + dataSectors);
        int headerSpace = majorVersion == 4 ? sectorSize : HeaderSize;
        byte[] file = new byte[checked(headerSpace + (totalSectors * sectorSize))];
        uint[] fat = new uint[fatSectors * perSector];
        Array.Fill(fat, FreeSector);

        uint next = 0;
        uint fatStart = next;
        for (int i = 0; i < fatSectors; i++)
            fat[next++] = FatSector;

        uint difatStart = difatSectors == 0 ? EndOfChain : next;
        for (int i = 0; i < difatSectors; i++)
            fat[next++] = DifatSector;

        uint directoryStart = Chain(fat, ref next, directorySectors);
        uint miniFatStart = Chain(fat, ref next, miniFatSectors);
        Span<byte> Sector(uint index) => file.AsSpan(headerSpace + (int)(index * sectorSize), sectorSize);

        // Streams in the mini stream, and the mini FAT that chains them
        uint[] miniFat = new uint[miniFatSectors * perSector];
        Array.Fill(miniFat, FreeSector);
        byte[] miniStream = new byte[miniStreamSectors * sectorSize];

        uint nextMini = 0;

        foreach (CfbEntry stream in miniStreams)
        {
            stream.StartSector = nextMini;
            stream.Data.CopyTo(miniStream.AsSpan((int)(nextMini * MiniSectorSize)));
            Chain(miniFat, ref nextMini, Ceiling(stream.Data.Length, MiniSectorSize));
        }

        foreach (CfbEntry stream in regularStreams)
        {
            uint start = Chain(fat, ref next, Ceiling(stream.Data.Length, sectorSize));
            stream.StartSector = start;
            stream.Data.CopyTo(file.AsSpan(headerSpace + (int)(start * sectorSize)));
        }

        uint miniStreamStart = Chain(fat, ref next, miniStreamSectors);

        WriteSectors(miniStream, miniStreamStart, sectorSize, Sector);
        WriteSectors(ToBytes(miniFat), miniFatStart, sectorSize, Sector);

        byte[] directory = new byte[directorySectors * sectorSize];
        WriteDirectory(entries, directory, miniStreamStart, miniStreamSize, majorVersion);
        WriteSectors(directory, directoryStart, sectorSize, Sector);

        byte[] fatBytes = ToBytes(fat);
        for (int i = 0; i < fatSectors; i++)
            fatBytes.AsSpan(i * sectorSize, sectorSize).CopyTo(Sector(fatStart + (uint)i));

        // The header lists the first 109 FAT sectors and the DIFAT sectors list the rest, each ending with the next DIFAT sector
        Span<byte> header = file;
        Signature.CopyTo(header);
        WriteUInt16LittleEndian(header[0x18..], 0x3E);
        WriteUInt16LittleEndian(header[0x1A..], majorVersion);
        WriteUInt16LittleEndian(header[0x1C..], 0xFFFE);
        WriteUInt16LittleEndian(header[0x1E..], (ushort)(majorVersion == 4 ? 12 : 9));
        WriteUInt16LittleEndian(header[0x20..], 6);
        WriteUInt32LittleEndian(header[0x28..], majorVersion == 4 ? (uint)directorySectors : 0);
        WriteUInt32LittleEndian(header[0x2C..], (uint)fatSectors);
        WriteUInt32LittleEndian(header[0x30..], directoryStart);
        WriteUInt32LittleEndian(header[0x38..], MiniStreamCutoff);
        WriteUInt32LittleEndian(header[0x3C..], miniFatStart);
        WriteUInt32LittleEndian(header[0x40..], (uint)miniFatSectors);
        WriteUInt32LittleEndian(header[0x44..], difatStart);
        WriteUInt32LittleEndian(header[0x48..], (uint)difatSectors);

        for (int i = 0; i < HeaderDifatCount; i++)
            WriteUInt32LittleEndian(header[(0x4C + (i * 4))..], i < fatSectors ? fatStart + (uint)i : FreeSector);

        long listed = HeaderDifatCount;

        for (int i = 0; i < difatSectors; i++)
        {
            Span<byte> sector = Sector(difatStart + (uint)i);
            for (int j = 0; j < perSector - 1; j++, listed++)
                WriteUInt32LittleEndian(sector[(j * 4)..], listed < fatSectors ? fatStart + (uint)listed : FreeSector);

            WriteUInt32LittleEndian(sector[((perSector - 1) * 4)..], i == difatSectors - 1 ? EndOfChain : difatStart + (uint)i + 1);
        }

        return file;
    }

    /// <summary>Orders names as the red-black trees of compound files do: shorter names first, then by their upper case.</summary>
    internal static int CompareNames(string a, string b)
    {
        if (a.Length != b.Length)
            return a.Length.CompareTo(b.Length);

        for (int i = 0; i < a.Length; i++)
        {
            int diff = char.ToUpperInvariant(a[i]).CompareTo(char.ToUpperInvariant(b[i]));
            if (diff != 0)
                return diff;
        }

        return 0;
    }

    private static void Collect(CfbEntry entry, List<CfbEntry> entries)
    {
        entries.Add(entry);
        entry.Children.Sort((a, b) => CompareNames(a.Name, b.Name));

        foreach (CfbEntry child in entry.Children)
            Collect(child, entries);
    }

    private static void WriteDirectory(List<CfbEntry> entries, byte[] directory, uint miniStreamStart, long miniStreamSize, ushort majorVersion)
    {
        for (int i = 0; i < entries.Count; i++)
            entries[i].Id = i;

        uint[] left = new uint[entries.Count];
        uint[] right = new uint[entries.Count];
        uint[] child = new uint[entries.Count];
        bool[] red = new bool[entries.Count];
        Array.Fill(left, NoStream);
        Array.Fill(right, NoStream);
        Array.Fill(child, NoStream);

        // Each storage's children form a balanced tree: the levels that are full are black and the last, partial level is red, so every path has as many black nodes
        foreach (CfbEntry storage in entries.Where(x => x.IsStorage && x.Children.Count > 0))
        {
            int[] childIds = [.. storage.Children.Select(x => x.Id)];
            int fullLevels = (int)Math.Log2(childIds.Length + 1);
            child[storage.Id] = (uint)Balance(childIds, 0, childIds.Length - 1, 0, fullLevels, left, right, red);
        }

        for (int i = 0; i < directory.Length / DirectoryEntrySize; i++)
        {
            Span<byte> entry = directory.AsSpan(i * DirectoryEntrySize, DirectoryEntrySize);

            if (i >= entries.Count)
            {
                // Unused entries
                WriteUInt32LittleEndian(entry[68..], NoStream);
                WriteUInt32LittleEndian(entry[72..], NoStream);
                WriteUInt32LittleEndian(entry[76..], NoStream);
                continue;
            }

            CfbEntry e = entries[i];
            if (e.Name.Length > 31)
                throw new InvalidDataException($"The compound file entry name '{e.Name}' is longer than 31 characters.");

            for (int c = 0; c < e.Name.Length; c++)
                WriteUInt16LittleEndian(entry[(c * 2)..], e.Name[c]);

            WriteUInt16LittleEndian(entry[64..], (ushort)((e.Name.Length + 1) * 2));
            entry[66] = e.Type;
            entry[67] = red[i] ? (byte)0 : (byte)1;
            WriteUInt32LittleEndian(entry[68..], left[i]);
            WriteUInt32LittleEndian(entry[72..], right[i]);
            WriteUInt32LittleEndian(entry[76..], child[i]);
            e.Clsid.CopyTo(entry[80..]);
            WriteUInt32LittleEndian(entry[96..], e.StateBits);
            WriteUInt64LittleEndian(entry[100..], e.CreationTime);
            WriteUInt64LittleEndian(entry[108..], e.ModifiedTime);

            uint start;
            long size = 0;

            if (e.Type == CfbEntry.RootType)
            {
                start = miniStreamSize == 0 ? EndOfChain : miniStreamStart;
                size = miniStreamSize;
            }
            else if (e.Type == CfbEntry.StreamType)
            {
                start = e.Data.Length == 0 ? EndOfChain : e.StartSector;
                size = e.Data.Length;
            }
            else
                start = 0;

            WriteUInt32LittleEndian(entry[116..], start);
            WriteUInt64LittleEndian(entry[120..], (ulong)size);

            if (majorVersion == 3 && size > uint.MaxValue)
                throw new InvalidDataException("A version 3 compound file cannot hold a stream of 4 GiB or more.");
        }
    }

    private static int Balance(int[] ids, int low, int high, int depth, int fullLevels, uint[] left, uint[] right, bool[] red)
    {
        if (low > high)
            return -1;

        int middle = (low + high + 1) / 2;
        int id = ids[middle];
        red[id] = depth >= fullLevels;

        int l = Balance(ids, low, middle - 1, depth + 1, fullLevels, left, right, red);
        int r = Balance(ids, middle + 1, high, depth + 1, fullLevels, left, right, red);
        left[id] = l < 0 ? NoStream : (uint)l;
        right[id] = r < 0 ? NoStream : (uint)r;
        return id;
    }

    // Chains count sectors from next in the table, and returns the first, or EndOfChain for none
    private static uint Chain(uint[] table, ref uint next, long count)
    {
        if (count == 0)
            return EndOfChain;

        uint start = next;
        for (long i = 0; i < count; i++, next++)
            table[next] = i == count - 1 ? EndOfChain : next + 1;

        return start;
    }

    private static void WriteSectors(byte[] data, uint start, int sectorSize, SectorAccessor sector)
    {
        for (int i = 0; i < data.Length / sectorSize; i++)
            data.AsSpan(i * sectorSize, sectorSize).CopyTo(sector(start + (uint)i));
    }

    private static byte[] ToBytes(uint[] values)
    {
        byte[] bytes = new byte[values.Length * 4];
        for (int i = 0; i < values.Length; i++)
            WriteUInt32LittleEndian(bytes.AsSpan(i * 4), values[i]);

        return bytes;
    }

    private static long Ceiling(long value, long unit) => ((value + unit) - 1) / unit;

    private static long StreamSize(ReadOnlySpan<byte> entry, ushort major)
    {
        // Version 3 files may have anything in the upper half of the size
        ulong size = major == 3 ? ReadUInt32LittleEndian(entry[120..]) : ReadUInt64LittleEndian(entry[120..]);
        if (size > int.MaxValue)
            throw new InvalidFileException("A compound file stream is too large.");

        return (long)size;
    }

    private delegate Span<byte> SectorAccessor(uint index);

    private ref struct Reader(ReadOnlySpan<byte> data, int sectorSize, long sectorCount)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private readonly int _headerSpace = sectorSize == 4096 ? 4096 : HeaderSize;
        private readonly HashSet<uint> _seen = [];

        // Streams do not share sectors, so together they fit in the file, whose last sector may be cut short
        private long _remaining = data.Length + (long)sectorSize;

        internal uint[] Fat { get; set; } = [];
        internal uint[] MiniFat { get; set; } = [];
        internal byte[] MiniStream { get; set; } = [];
        internal byte[] Directory { get; set; } = [];
        internal ushort Major { get; set; }

        internal readonly ReadOnlySpan<byte> Sector(uint index)
        {
            if (index >= sectorCount)
                throw new InvalidFileException("A compound file sector is outside the file.");

            long offset = _headerSpace + (index * sectorSize);
            int length = (int)Math.Min(sectorSize, _data.Length - offset);

            // The last sector may be cut short
            if (length < sectorSize)
            {
                byte[] padded = new byte[sectorSize];
                _data.Slice((int)offset, length).CopyTo(padded);
                return padded;
            }

            return _data.Slice((int)offset, sectorSize);
        }

        internal readonly byte[] ReadChain(uint start, long? size)
        {
            List<uint> sectors = Follow(Fat, start, sectorCount);
            long available = (long)sectors.Count * sectorSize;

            // Before the allocation, as the size is not to be trusted
            if (size > available)
                throw new InvalidFileException("A compound file stream is shorter than its size.");

            byte[] result = new byte[size ?? available];

            for (int i = 0; i < sectors.Count && (long)i * sectorSize < result.Length; i++)
            {
                ReadOnlySpan<byte> sector = Sector(sectors[i]);
                int length = (int)Math.Min(sectorSize, result.Length - ((long)i * sectorSize));
                sector[..length].CopyTo(result.AsSpan(i * sectorSize));
            }

            return result;
        }

        internal readonly byte[] ReadMiniChain(uint start, long size)
        {
            List<uint> sectors = Follow(MiniFat, start, MiniStream.Length / MiniSectorSize);
            if ((long)sectors.Count * MiniSectorSize < size)
                throw new InvalidFileException("A compound file stream is shorter than its size.");

            byte[] result = new byte[size];

            for (int i = 0; (long)i * MiniSectorSize < size; i++)
            {
                int length = (int)Math.Min(MiniSectorSize, size - ((long)i * MiniSectorSize));
                MiniStream.AsSpan((int)(sectors[i] * MiniSectorSize), length).CopyTo(result.AsSpan(i * MiniSectorSize));
            }

            return result;
        }

        internal CfbEntry ReadEntry(uint id, int depth)
        {
            if (depth > MaximumDepth)
                throw new InvalidFileException("The compound file storages are nested too deeply.");

            if (id >= Directory.Length / DirectoryEntrySize || !_seen.Add(id))
                throw new InvalidFileException("The compound file directory is invalid.");

            ReadOnlySpan<byte> entry = Directory.AsSpan((int)id * DirectoryEntrySize, DirectoryEntrySize);
            int nameLength = ReadUInt16LittleEndian(entry[64..]);
            if (nameLength is < 2 or > 64 || nameLength % 2 != 0)
                throw new InvalidFileException("A compound file entry name is invalid.");

            char[] name = new char[(nameLength / 2) - 1];
            for (int i = 0; i < name.Length; i++)
                name[i] = (char)ReadUInt16LittleEndian(entry[(i * 2)..]);

            byte type = entry[66];
            if (type is not (CfbEntry.StorageType or CfbEntry.StreamType or CfbEntry.RootType) || type == CfbEntry.RootType != (id == 0))
                throw new InvalidFileException("A compound file entry has an invalid type.");

            CfbEntry result = new CfbEntry
            {
                Name = new string(name),
                Type = type,
                Clsid = entry.Slice(80, 16).ToArray(),
                StateBits = ReadUInt32LittleEndian(entry[96..]),
                CreationTime = ReadUInt64LittleEndian(entry[100..]),
                ModifiedTime = ReadUInt64LittleEndian(entry[108..])
            };

            if (type == CfbEntry.StreamType)
            {
                long size = StreamSize(entry, Major);
                _remaining -= size;

                if (_remaining < 0)
                    throw new InvalidFileException("The compound file streams are larger than the file.");

                uint start = ReadUInt32LittleEndian(entry[116..]);

                if (size == 0)
                    result.Data = [];
                else
                    result.Data = size < MiniStreamCutoff ? ReadMiniChain(start, size) : ReadChain(start, size);
            }
            else
                AddChildren(result, ReadUInt32LittleEndian(entry[76..]), depth);

            return result;
        }

        // The children of a storage form a binary tree through their left and right siblings
        private void AddChildren(CfbEntry storage, uint id, int depth)
        {
            // In order, without recursion, as some writers chain all siblings through their right sibling
            Stack<uint> pending = new Stack<uint>();
            uint current = id;
            int entries = Directory.Length / DirectoryEntrySize;
            HashSet<string> names = new HashSet<string>(StringComparer.Ordinal);

            while (current != NoStream || pending.Count > 0)
            {
                while (current != NoStream)
                {
                    if (current >= entries || pending.Count >= entries)
                        throw new InvalidFileException("The compound file directory is invalid.");

                    pending.Push(current);
                    current = ReadUInt32LittleEndian(Directory.AsSpan(((int)current * DirectoryEntrySize) + 68));
                }

                uint next = pending.Pop();
                CfbEntry child = ReadEntry(next, depth + 1);

                // Readers would disagree on which of the entries the name refers to
                if (!names.Add(child.Name))
                    throw new InvalidFileException("A compound file storage has two entries with the same name.");

                storage.Children.Add(child);
                current = ReadUInt32LittleEndian(Directory.AsSpan(((int)next * DirectoryEntrySize) + 72));
            }
        }

        private static List<uint> Follow(uint[] table, uint start, long limit)
        {
            List<uint> sectors = [];
            uint sector = start;

            while (sector != EndOfChain)
            {
                // The table may list more sectors than the file or the mini stream holds
                if (sector > MaxRegularSector || sector >= table.Length || sector >= limit || sectors.Count >= limit)
                    throw new InvalidFileException("A compound file sector chain is invalid.");

                sectors.Add(sector);
                sector = table[sector];
            }

            return sectors;
        }
    }
}