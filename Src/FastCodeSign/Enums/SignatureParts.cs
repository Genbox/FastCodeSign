namespace Genbox.FastCodeSign.Enums;

/// <summary>Parts of an Authenticode signature that <see cref="CodeSignProvider.RemoveSignatureParts" /> can remove, as signtool remove does.</summary>
[Flags]
public enum SignatureParts
{
    None = 0,

    /// <summary>The unsigned attributes of the signer, which hold its timestamp and nested signatures, as signtool remove /u removes them.</summary>
    UnsignedAttributes = 1,

    /// <summary>Every certificate but the signer's, such as intermediate CAs, as signtool remove /c removes them.</summary>
    Certificates = 2
}
