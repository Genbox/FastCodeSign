using System.Text;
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
        WriteUInt32LittleEndian(data.AsSpan(20), (uint)((commandsEnd + size) - HeaderSize));
        return data;
    }

    /// <summary>
    /// A minimal 32-bit executable, which today's clang cannot link: the header, __PAGEZERO, __TEXT with a one-instruction __text section and __LINKEDIT.
    /// <paramref name="bigEndian" /> writes it in big-endian byte order, as PowerPC files are.
    /// </summary>
    internal static byte[] Build32(uint cpuType, uint cpuSubType, bool bigEndian, byte[] code)
    {
        const int pageSize = 0x1000;
        const int segmentSize = 56;
        const int sectionSize = 68;
        const int commandsSize = segmentSize + (segmentSize + sectionSize) + segmentSize;
        const int linkEditSize = 16;

        byte[] data = new byte[pageSize + linkEditSize];
        int at = 0;

        void U32(uint value)
        {
            if (bigEndian)
                WriteUInt32BigEndian(data.AsSpan(at), value);
            else
                WriteUInt32LittleEndian(data.AsSpan(at), value);

            at += 4;
        }

        void Name(string name)
        {
            Encoding.ASCII.GetBytes(name).CopyTo(data, at);
            at += 16;
        }

        void Segment(string name, uint vmAddress, uint vmSize, uint fileOffset, uint fileSize, uint protection, uint sections)
        {
            U32(0x1); // LC_SEGMENT
            U32(segmentSize + (sections * sectionSize));
            Name(name);
            U32(vmAddress);
            U32(vmSize);
            U32(fileOffset);
            U32(fileSize);
            U32(protection);
            U32(protection);
            U32(sections);
            U32(0);
        }

        U32(0xFEEDFACE);
        U32(cpuType);
        U32(cpuSubType);
        U32(2); // MH_EXECUTE
        U32(3);
        U32(commandsSize);
        U32(1); // MH_NOUNDEFS

        const uint codeOffset = 0x800;
        Segment("__PAGEZERO", 0, pageSize, 0, 0, 0, 0);
        Segment("__TEXT", pageSize, pageSize, 0, pageSize, 5, 1);
        Name("__text");
        Name("__TEXT");
        U32(pageSize + codeOffset);
        U32((uint)code.Length);
        U32(codeOffset);
        U32(2); // Aligned to 4
        U32(0);
        U32(0);
        U32(0x80000400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        U32(0);
        U32(0);
        Segment("__LINKEDIT", 2 * pageSize, pageSize, pageSize, linkEditSize, 1, 0);

        code.CopyTo(data, codeOffset);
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