using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Handlers;

namespace Genbox.FastCodeSign.Internal.MachObject;

/// <summary>Verifies the signature of one architecture of the code in a bundle, both its main executable and the code nested in it.</summary>
internal static class SliceVerifier
{
    /// <summary>
    /// Returns false, or throws an exception that <see cref="SignatureErrors.IsInvalidSignature" /> knows, when the slice is not signed or does not match its signature.
    /// </summary>
    /// <param name="context">The parsed slice.</param>
    /// <param name="slice">The slice.</param>
    /// <param name="cdHash">The CDHash the signature is identified by, or null when a CMS lists none.</param>
    internal static bool Verify(MachOContext context, ReadOnlySpan<byte> slice, out byte[]? cdHash)
    {
        cdHash = null;

        if (!context.IsSigned)
            return false;

        if (MachObjectFormatHandler.IsAdHoc(context, slice))
        {
            cdHash = MachObjectFormatHandler.VerifyAdHoc(context, slice);
            return true;
        }

        IFormatHandler handler = new MachObjectFormatHandler();
        ReadOnlySpan<byte> signature = handler.ExtractSignature(context, slice);

        // Extra sanity checks before delegating decoding to SignedCms
        if (AsnDecoder.TryReadEncodedValue(signature, AsnEncodingRules.BER, out Asn1Tag tag, out _, out _, out int bytesConsumed) && (!tag.HasSameClassAndValue(Asn1Tag.Sequence) || signature.Length != bytesConsumed))
            return false;

        SignedCms signedCms = new SignedCms();
        signedCms.Decode(signature);

        // FCS-001: Each architecture must verify its detached CMS over its embedded CodeDirectory.
        handler.CheckSignature(context, slice, signedCms);

        if (!handler.ExtractHashFromSignedCms(signedCms, out byte[]? digest, out HashAlgorithmName algorithm) || !digest.SequenceEqual(handler.ComputeHash(context, slice, algorithm)))
            return false;

        if (MachObjectFormatHandler.TryGetCdHash(signedCms, out byte[]? signedCdHash))
            cdHash = signedCdHash;

        return true;
    }
}
