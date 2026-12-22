using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal.Msi;

/// <summary>A Windows Installer file: a compound file whose root holds the signature in the \u0005DigitalSignature stream.</summary>
internal sealed class MsiContext : IContext
{
    internal const string DigitalSignature = "\u0005DigitalSignature";
    internal const string DigitalSignatureEx = "\u0005MsiDigitalSignatureEx";

    // The root CLSIDs of installer databases, patches and transforms
    private static readonly Guid[] InstallerClasses =
    [
        new Guid("000C1084-0000-0000-C000-000000000046"),
        new Guid("000C1086-0000-0000-C000-000000000046"),
        new Guid("000C1082-0000-0000-C000-000000000046")
    ];

    internal required CfbEntry Root { get; init; }
    internal required ushort MajorVersion { get; init; }
    internal CfbEntry? Signature => Root.Children.Find(x => x.Type == CfbEntry.StreamType && x.Name == DigitalSignature);
    public bool IsSigned => Signature != null;

    // Only a stream holds a signature. A storage with one of the names is content, which the digest must cover, or it could be added to a signed file.
    internal static bool IsSignatureStream(CfbEntry entry) => entry.Type == CfbEntry.StreamType && entry.Name is (DigitalSignature or DigitalSignatureEx);

    internal static MsiContext Create(ReadOnlySpan<byte> data) => new MsiContext { Root = CompoundFile.Read(data), MajorVersion = CompoundFile.GetMajorVersion(data) };

    /// <summary>Whether the data is a compound file with the root class of an installer database, patch or transform.</summary>
    internal static bool IsInstallerFile(ReadOnlySpan<byte> data)
    {
        if (!CompoundFile.IsCompoundFile(data))
            return false;

        int sectorSize = ReadUInt16LittleEndian(data[0x1E..]) switch
        {
            9 => 512,
            12 => 4096,
            _ => 0
        };

        if (sectorSize == 0)
            return false;

        // The root is the first entry of the first directory sector
        long offset = ((long)ReadUInt32LittleEndian(data[0x30..]) + 1) * sectorSize;
        if (offset + 128 > data.Length)
            return false;

        Guid clsid = new Guid(data.Slice((int)offset + 80, 16));
        return data[(int)offset + 66] == CfbEntry.RootType && Array.IndexOf(InstallerClasses, clsid) >= 0;
    }

    /// <summary>The file with the signature streams, or without them when <paramref name="signature" /> is null, laid out anew.</summary>
    internal byte[] WriteWithSignature(byte[]? signature, byte[]? metadataHash = null)
    {
        Root.Children.RemoveAll(IsSignatureStream);

        if (signature != null && Root.Children.Exists(x => x.Name is DigitalSignature or DigitalSignatureEx))
            throw new InvalidFileException("The installer file has a storage with the name of a signature stream.");

        if (signature != null)
            Root.Children.Add(new CfbEntry { Name = DigitalSignature, Type = CfbEntry.StreamType, Data = signature });

        if (signature != null && metadataHash != null)
            Root.Children.Add(new CfbEntry { Name = DigitalSignatureEx, Type = CfbEntry.StreamType, Data = metadataHash });

        try
        {
            return CompoundFile.Write(Root, MajorVersion);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidFileException("The installer file cannot be written.", ex);
        }
    }
}