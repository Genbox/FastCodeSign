namespace Genbox.FastCodeSign.Internal.WinPe.Enums;

/// <summary>The named bits of SpcPeImageFlags. Bit n of the ASN.1 named bit list is the enum value 1 &lt;&lt; n, as <see cref="System.Formats.Asn1.AsnWriter.WriteNamedBitList(System.Enum, System.Formats.Asn1.Asn1Tag?)" /> expects.</summary>
[Flags]
internal enum SpcPeImageFlags : byte
{
    None = 0,
    IncludeResources = 1 << 0,
    IncludeDebugInfo = 1 << 1,
    IncludeImportAddressTable = 1 << 2
}
