using System.Formats.Asn1;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Internal.WinPe.Spc;

namespace Genbox.FastCodeSign.Internal.WinPe;

/// <summary>
/// The page hashes of a PE image (signtool /ph), which Windows code integrity checks as each page is loaded. They are a table of entries, each a 4-byte file
/// offset and the hash of the page there, and end with an entry for the end of the last section and an empty hash. They are carried in the SpcLink of
/// SpcPeImageData as a moniker: SpcSerializedObject { classId, serializedData SET OF SpcAttributeTypeAndOptionalValue { type, value SET OF OCTET STRING } }.
/// </summary>
internal static class PageHashes
{
    internal const string V1Oid = "1.3.6.1.4.1.311.2.3.1"; // SPC_PE_IMAGE_PAGE_HASHES_V1, SHA-1
    internal const string V2Oid = "1.3.6.1.4.1.311.2.3.2"; // SPC_PE_IMAGE_PAGE_HASHES_V2, SHA-256

    // Windows hashes 4 KiB pages, whatever the section alignment
    private const int PageSize = 4096;

    internal static readonly Guid ClassId = new Guid([0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6]);

    /// <summary>
    /// The SpcLink that holds the page hashes of the image. Like SignerSignEx3, they are hashed with the file digest algorithm, and typed V1 for SHA-1 and V2 for any
    /// other, although V2 is named for SHA-256.
    /// </summary>
    internal static SpcLink CreateLink(WinPeContext context, ReadOnlySpan<byte> data, HashAlgorithmName fileHash)
    {
        bool v1 = fileHash == HashAlgorithmName.SHA1;
        byte[] table = Compute(context, data, fileHash);

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(v1 ? V1Oid : V2Oid);
            using (writer.PushSetOf())
                writer.WriteOctetString(table);
        }

        return new SpcLink(Moniker: new SpcSerializedObject(ClassId, writer.Encode()));
    }

    /// <summary>
    /// Reads the page hash table and its hash algorithm from an SpcSerializedObject, or returns false when it holds none. V2 hashes use the file digest algorithm,
    /// as SignerSignEx3 writes them.
    /// </summary>
    internal static bool TryRead(SpcSerializedObject moniker, HashAlgorithmName fileHash, out byte[] table, out HashAlgorithmName hash)
    {
        table = [];
        hash = default;

        if (moniker.ClassId != ClassId)
            return false;

        AsnReader set = new AsnReader(moniker.SerializedData, AsnEncodingRules.DER).ReadSetOf();
        AsnReader attribute = set.ReadSequence();
        string oid = attribute.ReadObjectIdentifier();
        hash = oid switch
        {
            V1Oid => HashAlgorithmName.SHA1,
            V2Oid => fileHash,
            _ => throw new InvalidDataException($"Unknown page hash type {oid}.")
        };

        AsnReader values = attribute.ReadSetOf();
        table = values.ReadOctetString();
        values.ThrowIfNotEmpty();
        attribute.ThrowIfNotEmpty();
        set.ThrowIfNotEmpty();
        return true;
    }

    internal static byte[] Compute(WinPeContext context, ReadOnlySpan<byte> data, HashAlgorithmName hash)
    {
        int pageSize = PageSize;
        int sizeOfHeaders = checked((int)context.SizeOfHeaders);
        int hashSize = HashSize(hash);
        int entrySize = 4 + hashSize;

        if (sizeOfHeaders > pageSize || sizeOfHeaders > data.Length)
            throw new InvalidDataException("The image headers do not fit in one page, so it cannot have page hashes.");

        List<(int Offset, int Size)> sections = new List<(int, int)>(context.NumberOfSections);

        for (int i = 0; i < context.NumberOfSections; i++)
        {
            ReadOnlySpan<byte> header = data.Slice(checked((int)context.SectionTableOffset + (i * 40)), 40);
            int size = checked((int)ReadUInt32LittleEndian(header[16..]));
            int offset = checked((int)ReadUInt32LittleEndian(header[20..]));

            if (size == 0)
                continue;

            if (offset > data.Length || size > data.Length - offset)
                throw new InvalidDataException("A section extends past the end of the file.");

            sections.Add((offset, size));
        }

        // The table lists pages by file offset, which the section table does not have to follow
        sections.Sort(static (a, b) => a.Offset.CompareTo(b.Offset));

        int pages = 1 + sections.Sum(x => ((x.Size + pageSize) - 1) / pageSize) + 1;
        byte[] table = new byte[checked(pages * entrySize)];
        byte[] zeroes = new byte[pageSize];
        int entry = 0;

        using IncrementalHash hasher = IncrementalHash.CreateHash(hash);

        // The headers are the first page, without the CheckSum and the certificate table entry, as the image hash leaves them out, and padded with zeroes
        hasher.AppendData(data[..(int)context.ChecksumOffset]);
        hasher.AppendData(data[((int)context.ChecksumOffset + 4)..(int)context.SecurityDirOffset]);
        hasher.AppendData(data[((int)context.SecurityDirOffset + 8)..sizeOfHeaders]);
        hasher.AppendData(zeroes.AsSpan(0, pageSize - sizeOfHeaders));
        WriteEntry(0);

        int end = 0;

        foreach ((int offset, int size) in sections)
        {
            for (int pos = 0; pos < size; pos += pageSize)
            {
                int length = Math.Min(pageSize, size - pos);
                hasher.AppendData(data.Slice(offset + pos, length));
                hasher.AppendData(zeroes.AsSpan(0, pageSize - length));
                WriteEntry(offset + pos);
            }

            end = Math.Max(end, offset + size);
        }

        // The last entry marks the end of the last section, with an empty hash
        WriteUInt32LittleEndian(table.AsSpan(entry * entrySize), checked((uint)end));
        return table;

        void WriteEntry(int offset)
        {
            Span<byte> span = table.AsSpan(entry * entrySize, entrySize);
            WriteUInt32LittleEndian(span, checked((uint)offset));
            hasher.GetHashAndReset(span[4..]);
            entry++;
        }
    }

    private static int HashSize(HashAlgorithmName hash) => hash.Name switch
    {
        nameof(HashAlgorithmName.SHA1) => 20,
        nameof(HashAlgorithmName.SHA256) => 32,
        nameof(HashAlgorithmName.SHA384) => 48,
        nameof(HashAlgorithmName.SHA512) => 64,
        _ => throw new NotSupportedException($"Page hashes do not support {hash.Name}.")
    };
}