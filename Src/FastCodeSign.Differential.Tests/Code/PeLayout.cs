using System.Text;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>A minimal PE/COFF reader, written from the spec and kept independent of FastCodeSign, to locate the fields that signing changes.</summary>
internal sealed class PeLayout
{
    private PeLayout(int checksumOffset, int securityDirectoryOffset, uint certTableOffset, uint certTableSize, int headersEnd, (string Name, uint Offset, uint Size)[] sections)
    {
        ChecksumOffset = checksumOffset;
        SecurityDirectoryOffset = securityDirectoryOffset;
        CertTableOffset = certTableOffset;
        CertTableSize = certTableSize;
        HeadersEnd = headersEnd;
        Sections = sections;
    }

    internal int ChecksumOffset { get; }

    /// <summary>Offset of the IMAGE_DIRECTORY_ENTRY_SECURITY data directory entry (VirtualAddress, then Size).</summary>
    internal int SecurityDirectoryOffset { get; }

    internal uint CertTableOffset { get; }
    internal uint CertTableSize { get; }
    internal int HeadersEnd { get; }
    internal (string Name, uint Offset, uint Size)[] Sections { get; }

    internal static PeLayout Read(ReadOnlySpan<byte> data)
    {
        int peOffset = ReadInt32LittleEndian(data[0x3C..]);
        int numberOfSections = ReadUInt16LittleEndian(data[(peOffset + 6)..]);
        int sizeOfOptionalHeader = ReadUInt16LittleEndian(data[(peOffset + 20)..]);
        int optionalHeader = peOffset + 24;
        bool pe32Plus = ReadUInt16LittleEndian(data[optionalHeader..]) == 0x20B;

        int checksumOffset = optionalHeader + 64;
        int dataDirectories = optionalHeader + (pe32Plus ? 112 : 96);
        int securityDirectoryOffset = dataDirectories + (4 * 8);

        uint certTableOffset = 0;
        uint certTableSize = 0;

        // The security directory only exists when NumberOfRvaAndSizes covers it
        uint numberOfRvaAndSizes = ReadUInt32LittleEndian(data[(dataDirectories - 4)..]);

        if (numberOfRvaAndSizes > 4)
        {
            certTableOffset = ReadUInt32LittleEndian(data[securityDirectoryOffset..]);
            certTableSize = ReadUInt32LittleEndian(data[(securityDirectoryOffset + 4)..]);
        }

        int sectionTable = optionalHeader + sizeOfOptionalHeader;
        (string, uint, uint)[] sections = new (string, uint, uint)[numberOfSections];

        for (int i = 0; i < numberOfSections; i++)
        {
            ReadOnlySpan<byte> header = data.Slice(sectionTable + (i * 40), 40);
            string name = Encoding.ASCII.GetString(header[..8]).TrimEnd('\0');
            sections[i] = (name, ReadUInt32LittleEndian(header[20..]), ReadUInt32LittleEndian(header[16..]));
        }

        return new PeLayout(checksumOffset, securityDirectoryOffset, certTableOffset, certTableSize, sectionTable + (numberOfSections * 40), sections);
    }

    /// <summary>Gets the PKCS#7 SignedData in the first WIN_CERTIFICATE entry, trimmed to its DER length.</summary>
    internal byte[] GetFirstCms(ReadOnlySpan<byte> data)
    {
        if (CertTableSize == 0)
            throw new InvalidOperationException("The file has no certificate table.");

        ReadOnlySpan<byte> entry = data.Slice((int)CertTableOffset, (int)CertTableSize);
        uint length = ReadUInt32LittleEndian(entry);
        ReadOnlySpan<byte> cms = entry[8..(int)length];
        return cms[..DerLength(cms)].ToArray();
    }

    internal string Describe(int offset)
    {
        if (offset >= ChecksumOffset && offset < ChecksumOffset + 4)
            return "optional header CheckSum";

        if (offset >= SecurityDirectoryOffset && offset < SecurityDirectoryOffset + 8)
            return "certificate table data directory";

        if (offset < HeadersEnd)
            return "headers";

        if (CertTableSize != 0 && offset >= CertTableOffset && offset < CertTableOffset + CertTableSize)
            return offset < CertTableOffset + 8 ? "WIN_CERTIFICATE header" : $"certificate table at +{offset - CertTableOffset - 8} into the CMS";

        foreach ((string name, uint start, uint size) in Sections)
        {
            if (offset >= start && offset < start + size)
                return $"section {name}";
        }

        return "data outside the sections (gap, overlay or padding)";
    }

    private static int DerLength(ReadOnlySpan<byte> der)
    {
        if (der[1] < 0x80)
            return 2 + der[1];

        int count = der[1] & 0x7F;
        int length = 0;
        for (int i = 0; i < count; i++)
            length = (length << 8) | der[2 + i];

        return 2 + count + length;
    }
}