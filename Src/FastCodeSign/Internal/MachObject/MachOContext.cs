using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal.MachObject.Headers;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using static Genbox.FastCodeSign.Internal.MachObject.MachBinaryPrimitives;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal class MachOContext : IContext
{
    private static readonly byte[] LinkEditBytes = "__LINKEDIT"u8.ToArray();
    private static readonly byte[] TextBytes = "__TEXT"u8.ToArray();
    private static readonly byte[] InfoPlistBytes = "__info_plist\0\0\0\0"u8.ToArray();

    internal required bool IsLittleEndian { get; init; }
    internal required bool Is64Bit { get; init; }
    internal required MachHeader MachHeader { get; init; }
    internal required CodeSignatureHeader? CodeSignature { get; init; }
    internal required Segment LinkEdit { get; init; }
    internal required Segment Text { get; init; }

    /// <summary>The SDK version from LC_BUILD_VERSION or LC_VERSION_MIN_*, encoded as xxxx.yy.zz in nibbles, or 0 when there is none.</summary>
    internal uint SdkVersion { get; init; }

    /// <summary>
    /// The platform (PLATFORM_MACOS is 1, PLATFORM_IOS 2, PLATFORM_TVOS 3, PLATFORM_WATCHOS 4) and the minimum OS version, encoded like <see cref="SdkVersion" />,
    /// as Apple's MachOBase::version reads them: from the first LC_BUILD_VERSION, or else the first LC_VERSION_MIN_*. Both are 0 when there is neither.
    /// </summary>
    internal (uint Platform, uint MinVersion) Deployment { get; init; }

    /// <summary>The file range of the __TEXT,__info_plist section, which command line tools embed their Info.plist in, if there is one.</summary>
    internal (ulong Offset, ulong Size)? InfoPlist { get; init; }

    /// <summary>The offset and size of the first LC_UUID command, if there is one.</summary>
    internal (int Offset, uint Size)? UuidCommand { get; init; }

    public required bool IsSigned { get; init; }

    public static MachOContext Create(ReadOnlySpan<byte> data)
    {
        //Note: I could be more strict here, but it is not well-defined what constitutes a "minimal mach object".
        if (data.Length < 4)
            throw new InvalidDataException("The Mach Object header is truncated.");

        MachMagic magic = (MachMagic)ReadUInt32BigEndian(data);

        (bool le, bool is64Bit) = magic switch
        {
            MachMagic.MachMagicLE => (true, false),
            MachMagic.MachMagic64LE => (true, true),
            MachMagic.MachMagicBE => (false, false),
            MachMagic.MachMagic64BE => (false, true),
            _ => throw new NotSupportedException($"Unsupported magic: {magic}")
        };

        int offset = 4;

        if (data.Length < offset + (is64Bit ? MachHeader.StructSize64 : MachHeader.StructSize32))
            throw new InvalidDataException("The Mach Object header is truncated.");

        MachHeader machHeader = MachHeader.Read(data[offset..], le);
        offset += is64Bit ? MachHeader.StructSize64 : MachHeader.StructSize32;

        if (machHeader.SizeOfCommands > data.Length - offset)
            throw new InvalidDataException("The Mach Object load commands are truncated.");

        int commandEnd = offset + (int)machHeader.SizeOfCommands;

        Segment? linkEdit = null;
        Segment? text = null;
        (ulong Offset, ulong Size)? infoPlist = null;
        CodeSignatureHeader? codeSignature = null;
        (int Offset, uint Size)? uuid = null;
        uint sdkVersion = 0;
        (uint Platform, uint MinVersion)? buildVersion = null;
        (uint Platform, uint MinVersion)? minVersion = null;

        for (int i = 0; i < machHeader.NumberOfCommands; i++)
        {
            if (offset + LoadCommandHeader.StructSize > commandEnd)
                throw new InvalidDataException("The Mach Object load command header is truncated.");

            LoadCommandHeader lcHeader = LoadCommandHeader.Read(data[offset..], le);
            if (lcHeader.Size < LoadCommandHeader.StructSize || lcHeader.Size > commandEnd - offset)
                throw new InvalidDataException("The Mach Object load command size is invalid.");

            int tempOffset = offset + LoadCommandHeader.StructSize;
            int nextOffset = offset + (int)lcHeader.Size;

            switch (lcHeader.Type)
            {
                case LoadCommandType.SEGMENT:

                    if (lcHeader.Size < 56)
                        throw new InvalidDataException("The Mach Object segment load command is truncated.");

                    if (linkEdit != null && text != null)
                        break; //We have found what we need

                    Segment seg32Header = Segment.Read32(data[tempOffset..], tempOffset, le);

                    if (seg32Header.Name.AsSpan(0, LinkEditBytes.Length).SequenceEqual(LinkEditBytes))
                        linkEdit = seg32Header;
                    else if (seg32Header.Name.AsSpan(0, TextBytes.Length).SequenceEqual(TextBytes))
                    {
                        text = seg32Header;
                        infoPlist = FindInfoPlist(data, tempOffset + 48, ReadU32(data[(tempOffset + 40)..], le), nextOffset, false, le);
                    }

                    break;
                case LoadCommandType.SEGMENT_64:

                    if (lcHeader.Size < 72)
                        throw new InvalidDataException("The Mach Object segment load command is truncated.");

                    if (linkEdit != null && text != null)
                        break; //We have found what we need

                    Segment seg64Header = Segment.Read64(data[tempOffset..], tempOffset, le);

                    if (seg64Header.Name.AsSpan(0, LinkEditBytes.Length).SequenceEqual(LinkEditBytes))
                        linkEdit = seg64Header;
                    else if (seg64Header.Name.AsSpan(0, TextBytes.Length).SequenceEqual(TextBytes))
                    {
                        text = seg64Header;
                        infoPlist = FindInfoPlist(data, tempOffset + 64, ReadU32(data[(tempOffset + 56)..], le), nextOffset, true, le);
                    }

                    break;
                case LoadCommandType.UUID:
                    uuid ??= (offset, lcHeader.Size);
                    break;
                case LoadCommandType.CODE_SIGNATURE:
                    if (lcHeader.Size < LoadCommandHeader.StructSize + CodeSignatureHeader.StructSize)
                        throw new InvalidDataException("The Mach Object code signature load command is truncated.");

                    codeSignature = CodeSignatureHeader.Read(data[tempOffset..], tempOffset, le);
                    break;
                case LoadCommandType.BUILD_VERSION:
                    // build_version_command { cmd, cmdsize, platform, minos, sdk, ntools }
                    if (lcHeader.Size < 24)
                        throw new InvalidDataException("The Mach Object build version load command is truncated.");

                    sdkVersion = ReadU32(data[(offset + 16)..], le);
                    buildVersion ??= (ReadU32(data[(offset + 8)..], le), ReadU32(data[(offset + 12)..], le));
                    break;
                case LoadCommandType.VERSION_MIN_MACOSX or LoadCommandType.VERSION_MIN_IPHONEOS or LoadCommandType.VERSION_MIN_TVOS or LoadCommandType.VERSION_MIN_WATCHOS:
                    // version_min_command { cmd, cmdsize, version, sdk }
                    if (lcHeader.Size < 16)
                        throw new InvalidDataException("The Mach Object minimum version load command is truncated.");

                    sdkVersion = ReadU32(data[(offset + 12)..], le);
                    minVersion ??= (lcHeader.Type switch
                    {
                        LoadCommandType.VERSION_MIN_MACOSX => 1u,
                        LoadCommandType.VERSION_MIN_IPHONEOS => 2u,
                        LoadCommandType.VERSION_MIN_TVOS => 3u,
                        _ => 4u
                    }, ReadU32(data[(offset + 8)..], le));

                    break;
            }

            //Add the size of the header to the offset so that it starts at the data for the load command
            //The size of the command also includes the header. We remove it.
            offset = nextOffset;
        }

        if (linkEdit == null)
            throw new InvalidOperationException("The Mach Object file does not contain a __LINKEDIT section.");

        if (text == null)
            throw new InvalidOperationException("The Mach Object file does not contain a __TEXT section.");

        if (codeSignature != null)
        {
            ulong sigEnd = (ulong)codeSignature.DataOffset + codeSignature.DataSize;
            if (codeSignature.DataOffset == 0 || codeSignature.DataSize == 0 || sigEnd > (ulong)data.Length)
                throw new InvalidDataException("The code signature load command points outside the file.");
        }

        return new MachOContext
        {
            IsSigned = codeSignature != null && codeSignature.DataOffset != 0 && codeSignature.DataSize != 0,
            IsLittleEndian = le,
            Is64Bit = is64Bit,
            MachHeader = machHeader,
            CodeSignature = codeSignature,
            LinkEdit = linkEdit,
            Text = text,
            SdkVersion = sdkVersion,
            Deployment = buildVersion ?? minVersion ?? (0, 0),
            InfoPlist = infoPlist,
            UuidCommand = uuid
        };
    }

    /// <summary>Finds the __info_plist section among the sections that follow a __TEXT segment command. section_64 is 80 bytes and section 68: sectname[16], segname[16], addr, size, offset, ...</summary>
    private static (ulong Offset, ulong Size)? FindInfoPlist(ReadOnlySpan<byte> data, int sectionsOffset, uint count, int commandEnd, bool is64Bit, bool le)
    {
        int sectionSize = is64Bit ? 80 : 68;
        if (count > (uint)(commandEnd - sectionsOffset) / (uint)sectionSize)
            throw new InvalidDataException("The Mach Object __TEXT sections are truncated.");

        for (int i = 0; i < count; i++)
        {
            ReadOnlySpan<byte> section = data.Slice(sectionsOffset + (i * sectionSize), sectionSize);
            if (!section[..16].SequenceEqual(InfoPlistBytes))
                continue;

            return is64Bit
                ? (ReadU32(section[48..], le), ReadU64(section[40..], le))
                : (ReadU32(section[40..], le), ReadU32(section[36..], le));
        }

        return null;
    }
}