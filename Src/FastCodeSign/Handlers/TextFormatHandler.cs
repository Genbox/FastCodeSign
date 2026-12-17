using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.TextFile;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Handlers;

[SuppressMessage("Design", "CA1033:Interface methods should be callable by child types")]
public abstract class TextFormatHandler : IFormatHandler
{
    private static readonly SearchValues<byte> Base64Chars = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="u8);

    private readonly string _commentStart;
    private readonly string _commentEnd;
    private readonly Encoding? _encoding;
    private readonly TextSignatureLayout _layout;

    protected TextFormatHandler(string commentStart, string commentEnd, Encoding? encoding) : this(commentStart, commentEnd, encoding, TextSignatureLayout.PowerShell) {}

    private protected TextFormatHandler(string commentStart, string commentEnd, Encoding? encoding, TextSignatureLayout layout)
    {
        _commentStart = commentStart;
        _commentEnd = commentEnd;
        _encoding = encoding;
        _layout = layout;
    }

    public abstract int MinValidSize { get; }
    public abstract string[] ValidExt { get; }
    public abstract bool IsValidHeader(ReadOnlySpan<byte> data);

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => TextContext.Create(data, _commentStart, _commentEnd, _encoding, _layout);

    public ReadOnlySpan<byte> ExtractSignature(IContext context, ReadOnlySpan<byte> data)
    {
        ArgumentNullException.ThrowIfNull(context);

        TextContext obj = (TextContext)context;

        //Get the base64 content of the signature (includes comments)
        ReadOnlySpan<byte> span = data[(obj.HeaderIdx + obj.HeaderSig.Length)..(obj.FooterIdx - obj.FooterSig.Length)];

        //The signature is always within the ASCII range, so if we have a UTF-16 encoding, let's convert the span to UTF-8.

        if (obj.Encoding.CodePage == 1200) // UTF-16LE
            return ConvertUtf16ToAscii(span, true);

        if (obj.Encoding.CodePage == 1201) // UTF-16BE
            return ConvertUtf16ToAscii(span, false);

        // Assume already UTF-8 / ASCII bytes
        return DecodeUtf8Base64(span);
    }

    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        TextContext obj = (TextContext)context;

        //The PowerShell SIP refuses to sign UTF-16 big-endian files ("The data is invalid") and WinVerifyTrust reports them as unsigned
        if (obj.Encoding.CodePage == 1201 && !_layout.SupportsUtf16BigEndian)
            throw new InvalidDataException("Windows does not support Authenticode signatures in UTF-16 big-endian files. Save the file as UTF-16 little-endian or UTF-8.");

        //If the data is signed, we omit the signature
        if (context.IsSigned)
            data = data[..obj.HeaderIdx];

        //Windows decodes such files with the system ANSI code page. It is only the same on all systems when the data is ASCII.
        if (obj.UsesAnsiCodePage && data.ContainsAnyExceptInRange((byte)0, (byte)0x7F))
            throw new InvalidDataException(_layout.DetectsUtf8WithoutBom
                ? "The file has no BOM and does not start with UTF-8 text, so Windows decodes it with the system ANSI code page. Specify the encoding or save the file with a BOM."
                : "The file has no BOM, so Windows decodes it with the system ANSI code page. Specify the encoding or save the file with a BOM.");

        //The digest covers UTF-16 little-endian text, so convert anything else
        if (obj.Encoding.CodePage != 1200)
        {
            try
            {
                data = Encoding.Convert(obj.Encoding, Encoding.Unicode, data.ToArray());
            }
            catch (DecoderFallbackException e)
            {
                throw new InvalidDataException("The file contains data that is invalid in encoding " + obj.Encoding.WebName, e);
            }
        }

        //The WSH SIP hashes the decoded text, without the BOM
        if (!_layout.HashesBom && data.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
            data = data[2..];

        using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);
        hasher.AppendData(data);

        if (_layout.HashesCharCount)
        {
            Span<byte> charCount = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(charCount, data.Length / 2);
            hasher.AppendData(charCount);
        }

        return hasher.GetHashAndReset();
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        TextContext obj = (TextContext)context;
        int length = obj.FooterIdx - obj.HeaderIdx;

        if (length <= 0)
            return 0;

        data.Slice(obj.HeaderIdx, length).Clear();
        return length;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        TextContext obj = (TextContext)context;
        Span<byte> startComment = obj.Encoding.GetBytes(_commentStart);
        Span<byte> endComment = obj.Encoding.GetBytes(_commentEnd);
        Span<byte> newLine = obj.Encoding.GetBytes(TextContext.NewLine);

        byte[] encoded = (signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.")).Encode();

        if (obj.Encoding.CodePage is 1200 or 1201)
            WriteUtf16(obj, allocation, startComment, endComment, newLine, encoded);
        else if (obj.Encoding.CodePage == 65001 || IsSingleByteAscii(obj.Encoding)) // UTF-8, or an ANSI code page given by the user
            WriteUtf8(obj, allocation, startComment, endComment, newLine, encoded);
        else
            throw new InvalidOperationException("Invalid encoding: " + obj.Encoding.CodePage);
    }

    private static bool IsSingleByteAscii(Encoding encoding)
    {
        //The signature is written as ASCII, so we only support single-byte encodings that encode ASCII as ASCII
        if (!encoding.IsSingleByte)
            return false;

        Span<char> chars = stackalloc char[128];
        Span<byte> bytes = stackalloc byte[128];

        for (int i = 0; i < chars.Length; i++)
            chars[i] = (char)i;

        if (encoding.GetBytes(chars, bytes) != bytes.Length)
            return false;

        for (int i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] != i)
                return false;
        }

        return true;
    }

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
        => SpcIndirectDataContent.TryGetDigest(signedCms, out digest, out algo);

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner)
    {
        X509Certificate2 certificate = signOptions.Certificate ?? throw new NotSupportedException("Ad hoc signing, without a certificate, is only for Mach-O files and bundles.");
        SigningCertificate.ThrowIfNotValidNow(certificate);

        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate, signOptions.PrivateKey)
        {
            DigestAlgorithm = signOptions.HashAlgorithm.ToOid()
        };

        if (signOptions.AdditionalCertificates != null)
            signer.Certificates.AddRange(signOptions.AdditionalCertificates.ToArray());

        byte[] hash = ((IFormatHandler)this).ComputeHash(context, data, signOptions.HashAlgorithm);

        SpcSpOpusInfo oi = SpcSpOpusInfo.Create(signOptions.Description, signOptions.DescriptionUrl?.OriginalString);
        signer.SignedAttributes.Add(new AsnEncodedData(SpcSpOpusInfo.ObjectIdentifier, oi.Encode()));

        // Like Windows (SignerSignEx3), write the optional SpcStatementType only for a certificate with the code signing EKU, not for one without an EKU
        // extension or with other EKUs
        if (certificate.HasExtendedKeyUsage(OidConstants.CodeSigningEku))
        {
            SpcStatementType st = new SpcStatementType([new Oid(OidConstants.MsKeyPurpose, "SPC_INDIVIDUAL_SP_KEY_PURPOSE_OBJID")]);
            signer.SignedAttributes.Add(new AsnEncodedData(SpcStatementType.ObjectIdentifier, st.Encode()));
        }

        configureSigner?.Invoke(signer);

        SpcIndirectDataContent dataContent = new SpcIndirectDataContent(_layout.SipInfo.Encode(),
            SpcSipInfo.ObjectIdentifier,
            signer.DigestAlgorithm,
            hash,
            null);

        return new Signature(AuthenticodeCms.Sign(dataContent, signer, signOptions.Silent), null);
    }

    //A last line of a few characters is appended to the line before it, as the WSH SIP writes it
    private int LineLength(int remaining) => remaining <= _layout.LineLength + _layout.LastLineMerge ? remaining : _layout.LineLength;

    private int LineCount(int base64Length)
    {
        int lineCount = ((base64Length + _layout.LineLength) - 1) / _layout.LineLength;
        return lineCount > 1 && base64Length - ((lineCount - 1) * _layout.LineLength) <= _layout.LastLineMerge ? lineCount - 1 : lineCount;
    }

    private void WriteUtf8(TextContext obj, IAllocation allocation, ReadOnlySpan<byte> startComment, ReadOnlySpan<byte> endComment, ReadOnlySpan<byte> newLine, byte[] encoded)
    {
        Span<byte> data = allocation.GetSpan();

        int base64Len = ((encoded.Length + 2) / 3) * 4;
        Span<byte> base64 = base64Len <= 2048 ? stackalloc byte[base64Len] : new byte[base64Len];

        if (Base64.EncodeToUtf8(encoded, base64, out _, out int written) != OperationStatus.Done)
            throw new InvalidOperationException("Failed to encode signature");

        base64 = base64[..written];

        int lineCount = LineCount(base64.Length);

        int headersLen = obj.HeaderSig.Length + obj.FooterSig.Length;
        int commentLen = ((startComment.Length + endComment.Length + newLine.Length) * lineCount) - newLine.Length; // no trailing newline after last line

        int oldLen = data.Length;
        allocation.SetLength((uint)(oldLen + headersLen + commentLen + base64.Length));

        data = allocation.GetSpan();
        int idx = oldLen;

        // Write header
        obj.HeaderSig.CopyTo(data[idx..]);
        idx += obj.HeaderSig.Length;

        int base64Rem = base64.Length;
        int base64Offset = 0;

        while (base64Rem > 0)
        {
            // Write start comment
            startComment.CopyTo(data[idx..]);
            idx += startComment.Length;

            int toWrite = LineLength(base64Rem);
            base64.Slice(base64Offset, toWrite).CopyTo(data[idx..]);
            idx += toWrite;

            if (endComment.Length > 0)
            {
                endComment.CopyTo(data[idx..]);
                idx += endComment.Length;
            }

            base64Rem -= toWrite;
            base64Offset += toWrite;

            if (base64Rem > 0)
            {
                //Write newline
                newLine.CopyTo(data[idx..]);
                idx += newLine.Length;
            }
        }

        // Write footer
        obj.FooterSig.CopyTo(data[idx..]);
    }

    private void WriteUtf16(TextContext obj, IAllocation allocation, ReadOnlySpan<byte> startComment, ReadOnlySpan<byte> endComment, ReadOnlySpan<byte> newLine, byte[] encoded)
    {
        Span<byte> data = allocation.GetSpan();

        int base64CharLen = ((encoded.Length + 2) / 3) * 4;
        Span<char> base64Chars = base64CharLen <= 2048 ? stackalloc char[base64CharLen] : new char[base64CharLen];

        if (!Convert.TryToBase64Chars(encoded, base64Chars, out int charsWritten))
            throw new InvalidOperationException("Failed to encode signature");

        base64Chars = base64Chars[..charsWritten];

        int lineCount = LineCount(charsWritten);

        // We will write the Base64 chars encoded as UTF-16 bytes. Compute the total byte count for the Base64 payload up front.
        int b64ByteLen = obj.Encoding.GetByteCount(base64Chars);

        int headersLen = obj.HeaderSig.Length + obj.FooterSig.Length;
        int commentLen = ((startComment.Length + endComment.Length + newLine.Length) * lineCount) - newLine.Length; // no trailing newline after last line

        int oldLen = data.Length;
        allocation.SetLength((uint)(oldLen + headersLen + commentLen + b64ByteLen));

        data = allocation.GetSpan();
        int idx = oldLen;

        // Write header
        obj.HeaderSig.CopyTo(data[idx..]);
        idx += obj.HeaderSig.Length;

        int base64Rem = base64Chars.Length;
        int base64Offset = 0;

        while (base64Rem > 0)
        {
            // Write start comment
            startComment.CopyTo(data[idx..]);
            idx += startComment.Length;

            int toWrite = LineLength(base64Rem);

            // Encode this 64-char (or tail) chunk into UTF-16 bytes directly into output
            ReadOnlySpan<char> chunk = base64Chars.Slice(base64Offset, toWrite);
            int bytesWritten = obj.Encoding.GetBytes(chunk, data[idx..]);
            idx += bytesWritten;

            if (endComment.Length > 0)
            {
                endComment.CopyTo(data[idx..]);
                idx += endComment.Length;
            }

            base64Rem -= toWrite;
            base64Offset += toWrite;

            if (base64Rem > 0)
            {
                // Write newline
                newLine.CopyTo(data[idx..]);
                idx += newLine.Length;
            }
        }

        // Write footer
        obj.FooterSig.CopyTo(data[idx..]);
    }

    private ReadOnlySpan<byte> DecodeUtf8Base64(ReadOnlySpan<byte> span)
    {
        //This method decodes the base64 inside a signature but also validates the format at the same time

        //Input:
        //<start-comment>MIIG6QYJKoZIhvcNAQcCoIIG2jCCBtYCAQExDjAMBggqhkiG9w0CBQUAMGgGCisG<end-comment>
        //<start-comment>pdcP2mPWgcj5SrZxJ+LXCuh5yw/hpngCNRc4eiC6oYvPWLL7VWh1sAxxKEl4<end-comment>

        int size = Base64.GetMaxDecodedFromUtf8Length(span.Length); //Length includes the comments, but it's fine.
        Span<byte> decoded = new byte[size];

        //We convert the comments to UTF-8 because we need to check them
        Span<byte> startComment = Encoding.UTF8.GetBytes(_commentStart);
        Span<byte> endComment = Encoding.UTF8.GetBytes(_commentEnd);
        Span<byte> newLine = Encoding.UTF8.GetBytes(TextContext.NewLine);

        int totalWritten = 0;
        int idx = 0;

        while (idx < span.Length)
        {
            //Check and then advance idx by start-comment
            ReadOnlySpan<byte> segment = span.Slice(idx, startComment.Length);
            if (!segment.SequenceEqual(startComment))
                throw new InvalidDataException("Invalid start comment.");

            idx += segment.Length;

            //Read 64 bytes of base64
            int toRead = LineLength(span.Length - idx - endComment.Length);
            if (toRead <= 0)
                throw new InvalidDataException("Invalid Base64 data.");

            segment = span.Slice(idx, toRead);

            //Base64.DecodeFromUtf8 skips whitespace (including CR/LF), so we must reject anything outside the Base64 alphabet first.
            //Otherwise a line inside the signature block (which is not covered by the hash) could carry script code.
            if (segment.IndexOfAnyExcept(Base64Chars) >= 0)
                throw new InvalidDataException("Invalid Base64 data.");

            if (Base64.DecodeFromUtf8(segment, decoded[totalWritten..], out _, out int bytesWritten) == OperationStatus.Done)
                totalWritten += bytesWritten;
            else
                throw new InvalidDataException("Invalid Base64 data.");

            idx += segment.Length;

            //Check and then advance idx by end-comment
            segment = span.Slice(idx, endComment.Length);
            if (!segment.SequenceEqual(endComment))
                throw new InvalidDataException("Invalid comment in data.");

            idx += segment.Length;

            //We might be at the very last line that does not have a newline
            if (idx >= span.Length)
                break;

            //Check and then advance idx by a newline
            segment = span.Slice(idx, newLine.Length);
            if (!segment.SequenceEqual(newLine))
                throw new InvalidDataException("Invalid newline in data.");

            idx += newLine.Length;
        }

        return decoded[..totalWritten];
    }

    private ReadOnlySpan<byte> ConvertUtf16ToAscii(ReadOnlySpan<byte> utf16Bytes, bool littleEndian)
    {
        //There is no byte -> byte conversion in .NET, so we need to do it ourselves.

        if ((utf16Bytes.Length & 1) != 0)
            throw new FormatException("UTF-16 payload must have an even byte length.");

        int charCount = utf16Bytes.Length / 2;

        // Rent to avoid allocating for large payloads.
        byte[] rented = ArrayPool<byte>.Shared.Rent(charCount);

        try
        {
            Span<byte> ascii = rented.AsSpan(0, charCount);

            if (littleEndian)
            {
                // UTF-16LE: [ascii, 0x00]
                for (int i = 0, j = 0; i < utf16Bytes.Length; i += 2, j++)
                {
                    if (utf16Bytes[i + 1] != 0 || utf16Bytes[i] > 0x7f)
                        throw new InvalidDataException("UTF-16 signature block contains non-ASCII data.");

                    ascii[j] = utf16Bytes[i];
                }
            }
            else
            {
                // UTF-16BE: [0x00, ascii]
                for (int i = 0, j = 0; i < utf16Bytes.Length; i += 2, j++)
                {
                    if (utf16Bytes[i] != 0 || utf16Bytes[i + 1] > 0x7f)
                        throw new InvalidDataException("UTF-16 signature block contains non-ASCII data.");

                    ascii[j] = utf16Bytes[i + 1];
                }
            }

            return DecodeUtf8Base64(ascii);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}