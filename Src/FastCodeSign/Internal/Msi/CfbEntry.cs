namespace Genbox.FastCodeSign.Internal.Msi;

/// <summary>An entry of a compound file (MS-CFB): a storage, which holds other entries, or a stream.</summary>
internal sealed class CfbEntry
{
    internal const byte StorageType = 1;
    internal const byte StreamType = 2;
    internal const byte RootType = 5;

    internal required string Name { get; init; }
    internal required byte Type { get; init; }
    internal byte[] Clsid { get; init; } = new byte[16];
    internal uint StateBits { get; init; }
    internal ulong CreationTime { get; init; }
    internal ulong ModifiedTime { get; init; }
    internal byte[] Data { get; set; } = [];
    internal List<CfbEntry> Children { get; } = [];

    // Where the writer put the entry
    internal int Id { get; set; }
    internal uint StartSector { get; set; }

    internal bool IsStorage => Type is StorageType or RootType;
}
