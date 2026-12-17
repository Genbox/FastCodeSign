using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Edits to thin 64-bit Mach-O files that the linker cannot produce, for the refusal and layout cases.</summary>
internal static class MachEdits
{
    private const uint SegmentCommand64 = 0x19;
    private const uint CodeSignatureCommand = 0x1D;
    private const uint RPathCommand = 0x8000001C;
    private const int HeaderSize = 32;

    /// <summary>
    /// Fills the padding between the load commands and the first section with an LC_RPATH command, leaving 8 bytes: too few for the 16-byte LC_CODE_SIGNATURE
    /// a signer must add.
    /// </summary>
    internal static byte[] FillHeaderPadding(byte[] input)
    {
        byte[] data = [.. input];
        uint commandCount = ReadUInt32LittleEndian(data.AsSpan(16));
        int commandsEnd = HeaderSize + (int)ReadUInt32LittleEndian(data.AsSpan(20));
        int gap = FirstSectionOffset(data) - commandsEnd;

        int size = (gap - 8) & ~7;
        if (size < 16)
            throw new InvalidOperationException($"The input has only {gap} bytes of header padding.");

        WriteUInt32LittleEndian(data.AsSpan(commandsEnd), RPathCommand);
        WriteUInt32LittleEndian(data.AsSpan(commandsEnd + 4), (uint)size);
        WriteUInt32LittleEndian(data.AsSpan(commandsEnd + 8), 12); // The path follows the command's fields
        "@loader_path"u8.CopyTo(data.AsSpan(commandsEnd + 12, size - 12));

        WriteUInt32LittleEndian(data.AsSpan(16), commandCount + 1);
        WriteUInt32LittleEndian(data.AsSpan(20), (uint)(commandsEnd + size - HeaderSize));
        return data;
    }

    /// <summary>Swaps LC_CODE_SIGNATURE with the load command before it, so it is no longer the last one.</summary>
    internal static byte[] MoveCodeSignatureCommand(byte[] input)
    {
        byte[] data = [.. input];
        List<(int Offset, int Size, uint Command)> commands = Commands(data);
        int index = commands.FindIndex(x => x.Command == CodeSignatureCommand);
        if (index < 1)
            throw new InvalidOperationException("The input has no LC_CODE_SIGNATURE after another load command.");

        (int prevOffset, int prevSize, _) = commands[index - 1];
        (int offset, int size, _) = commands[index];
        byte[] previous = input.AsSpan(prevOffset, prevSize).ToArray();

        input.AsSpan(offset, size).CopyTo(data.AsSpan(prevOffset));
        previous.CopyTo(data, prevOffset + size);
        return data;
    }

    private static List<(int Offset, int Size, uint Command)> Commands(byte[] data)
    {
        if (ReadUInt32LittleEndian(data) != 0xFEEDFACF)
            throw new InvalidOperationException("The input is not a thin 64-bit little-endian Mach-O file.");

        List<(int, int, uint)> commands = [];
        int offset = HeaderSize;
        uint count = ReadUInt32LittleEndian(data.AsSpan(16));

        for (uint i = 0; i < count; i++)
        {
            uint command = ReadUInt32LittleEndian(data.AsSpan(offset));
            int size = (int)ReadUInt32LittleEndian(data.AsSpan(offset + 4));
            commands.Add((offset, size, command));
            offset += size;
        }

        return commands;
    }

    private static int FirstSectionOffset(byte[] data)
    {
        int first = int.MaxValue;

        foreach ((int offset, _, _) in Commands(data).Where(x => x.Command == SegmentCommand64))
        {
            uint sections = ReadUInt32LittleEndian(data.AsSpan(offset + 64));
            for (int i = 0; i < sections; i++)
            {
                uint fileOffset = ReadUInt32LittleEndian(data.AsSpan(offset + 72 + (i * 80) + 48));
                if (fileOffset != 0)
                    first = Math.Min(first, (int)fileOffset);
            }
        }

        return first;
    }
}
