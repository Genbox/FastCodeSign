using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace Genbox.FastCodeSign.Internal.WinPe;

/// <summary>Numbers the signatures of an Authenticode signature as signtool and SignerTimeStampEx3 number them.</summary>
internal static class NestedSignatures
{
    /// <summary>
    /// Gets the values of the first signer's Ms-SpcNestedSignature attribute in the order Windows numbers them from 1: the most recently appended first, by
    /// descending sequenceNumber, not the order they are stored in, which DER sorts by encoding. Values without a sequence number come last, in stored order.
    /// </summary>
    internal static AsnEncodedData[] GetInIndexOrder(SignerInfo primary)
    {
        AsnEncodedData[] values = primary.UnsignedAttributes.Cast<CryptographicAttributeObject>()
                                         .Where(static x => x.Oid.Value == OidConstants.MsNestedSignature)
                                         .SelectMany(static x => x.Values.Cast<AsnEncodedData>())
                                         .ToArray();

        // OrderByDescending is stable, so values with equal (or no) sequence numbers keep their stored order
        return values.OrderByDescending(static x => GetSequenceNumber(x.RawData) ?? long.MinValue).ToArray();
    }

    private static long? GetSequenceNumber(byte[] encoded)
    {
        try
        {
            SignedCms cms = new SignedCms();
            cms.Decode(encoded);

            foreach (CryptographicAttributeObject attribute in cms.SignerInfos[0].SignedAttributes)
            {
                if (attribute.Oid.Value == OidConstants.SequenceNumber && attribute.Values.Count == 1 && new AsnReader(attribute.Values[0].RawData, AsnEncodingRules.DER).TryReadInt64(out long value))
                    return value;
            }
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException or ArgumentOutOfRangeException)
        {
            // A malformed value has no number; verification reports it
        }

        return null;
    }
}
