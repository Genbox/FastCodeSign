using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal.WinPe;

internal sealed class WinPeContext : IContext
{
    internal required uint ChecksumOffset { get; init; }
    internal required uint SecurityDirOffset { get; init; }
    internal required uint SecurityVirtualAddress { get; init; }
    internal required uint SecuritySize { get; init; }
    internal required uint SizeOfHeaders { get; init; }
    internal required uint SectionTableOffset { get; init; }
    internal required ushort NumberOfSections { get; init; }

    public required bool IsSigned { get; init; }

    public static WinPeContext Create(ReadOnlySpan<byte> data)
    {
        // Docs: https://upload.wikimedia.org/wikipedia/commons/1/1b/Portable_Executable_32_bit_Structure_in_SVG_fixed.svg

        if (data.Length < 64)
            throw new InvalidFileException("The file is too small to contain a valid DOS header.");

        ushort dosSignature = ReadUInt16LittleEndian(data);

        if (dosSignature != 0x5A4D) //MZ
            throw new InvalidFileException("The file has an invalid DOS signature.");

        // Docs/pe-format.md, "Signature (Image Only)" and "COFF File Header".
        // e_lfanew points to the four-byte PE signature followed by the 20-byte COFF header.
        uint coffHeaderOffset = ReadUInt32LittleEndian(data[60..]);

        if (coffHeaderOffset > (uint)(data.Length - 4))
            throw new InvalidFileException("The file has an invalid COFF header offset.");

        uint peSignature = ReadUInt32LittleEndian(data[(int)coffHeaderOffset..]);

        if (peSignature != 0x00004550) // "PE\0\0"
            throw new InvalidFileException("The file has an invalid PE signature.");

        if (coffHeaderOffset + 24 > (uint)data.Length)
            throw new InvalidFileException("The COFF header is truncated.");

        ushort numberOfSections = ReadUInt16LittleEndian(data[(int)(coffHeaderOffset + 6)..]);
        ushort sizeOfOptionalHeader = ReadUInt16LittleEndian(data[(int)(coffHeaderOffset + 20)..]);

        uint optionalHeaderOffset = coffHeaderOffset + 24;

        if (sizeOfOptionalHeader < sizeof(ushort) || optionalHeaderOffset + sizeOfOptionalHeader > (uint)data.Length)
            throw new InvalidFileException("The optional header is truncated.");

        // "Section Table (Section Headers)" defines a 40-byte record for each section.
        uint sectionTableEnd = optionalHeaderOffset + sizeOfOptionalHeader + (numberOfSections * 40u);
        if (sectionTableEnd > (uint)data.Length)
            throw new InvalidFileException("The section table is truncated.");

        // Docs/pe-format.md, "Optional Header Data Directories". NumberOfRvaAndSizes immediately
        // precedes the directory array. Both the count and SizeOfOptionalHeader must cover entry 4.
        ReadOnlySpan<byte> optionalHeader = data.Slice((int)optionalHeaderOffset, sizeOfOptionalHeader);
        int directoryStart = ReadUInt16LittleEndian(optionalHeader) switch
        {
            0x10b => 96, // PE32
            0x20b => 112, // PE32+
            _ => throw new InvalidFileException("The optional header has an invalid magic number.")
        };

        const int certificateIndex = 4;
        const int directorySize = 8;
        if (optionalHeader.Length < directoryStart + ((certificateIndex + 1) * directorySize))
            throw new InvalidFileException("The certificate directory entry is truncated.");

        uint directoryCount = ReadUInt32LittleEndian(optionalHeader[(directoryStart - 4)..]);
        if (directoryCount <= certificateIndex || directoryCount > (optionalHeader.Length - directoryStart) / directorySize)
            throw new InvalidFileException("The optional header has an invalid number of data directories.");

        // Unlike other directories, the certificate table uses a file offset instead of an RVA.
        int entry = directoryStart + (certificateIndex * directorySize);
        uint certificateOffset = ReadUInt32LittleEndian(optionalHeader[entry..]);
        uint certificateSize = ReadUInt32LittleEndian(optionalHeader[(entry + 4)..]);

        if (certificateOffset != 0 || certificateSize != 0)
        {
            uint sizeOfHeaders = ReadUInt32LittleEndian(optionalHeader[60..]);
            if (certificateOffset < sectionTableEnd || certificateOffset < sizeOfHeaders)
                throw new InvalidFileException("The certificate table points into the headers.");

            if (certificateSize <= 8 || certificateOffset % 8 != 0 || certificateSize % 8 != 0)
                throw new InvalidFileException("The certificate table has an invalid size or alignment.");

            // FastCodeSign requires a final table because signature removal truncates the file by its size.
            if (certificateOffset > (uint)data.Length || certificateSize != (uint)data.Length - certificateOffset)
                throw new InvalidFileException("The certificate table must end at the end of the file.");
        }

        return new WinPeContext
        {
            IsSigned = certificateSize != 0,
            ChecksumOffset = optionalHeaderOffset + 64,
            SecurityDirOffset = optionalHeaderOffset + (uint)entry,
            SecurityVirtualAddress = certificateOffset,
            SecuritySize = certificateSize,
            SizeOfHeaders = ReadUInt32LittleEndian(optionalHeader[60..]),
            SectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader,
            NumberOfSections = numberOfSections
        };
    }
}