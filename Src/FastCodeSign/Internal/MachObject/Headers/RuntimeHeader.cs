using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Internal.MachObject.Headers;

// https://github.com/apple-oss-distributions/xnu/blob/e3723e1f17661b24996789d8afc084c0c3303b26/osfmk/kern/cs_blobs.h (version 0x20500 fields)
[StructLayout(LayoutKind.Sequential)]
internal readonly record struct RuntimeHeader
{
    public const int StructSize = 8;

    public required uint Runtime { get; init; } // the SDK version the hardened runtime rules are taken from
    public required uint PreEncryptOffset { get; init; } // offset of the pre-encryption hashes, 0 when there are none

    public void Write(Span<byte> buffer)
    {
        WriteUInt32BigEndian(buffer, Runtime);
        WriteUInt32BigEndian(buffer[4..], PreEncryptOffset);
    }
}
