using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Xml;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal;

internal static class SignatureErrors
{
    /// <summary>
    /// Whether an exception thrown while a signature is verified means that the signature is invalid: the file is not to be trusted, so anything its parsers throw is
    /// a verdict on the file, not an error of the caller. Everything else, such as an I/O error, is not a verdict.
    /// </summary>
    internal static bool IsInvalidSignature(Exception ex) => ex is CryptographicException or InvalidDataException or InvalidFileException or ArgumentException or NotSupportedException or AsnContentException or XmlException or FormatException or OverflowException;
}
