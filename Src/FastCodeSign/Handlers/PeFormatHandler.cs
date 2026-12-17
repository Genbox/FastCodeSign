using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Internal.WinPe.Enums;
using Genbox.FastCodeSign.Internal.WinPe.Headers;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Handles Authenticode signatures in Windows Portable Executable (PE) images.
/// </summary>
public sealed class PeFormatHandler : IFormatHandler
{
    // The smallest valid PE file on Windows 7+ is:
    // x86: 252 bytes
    // x64: 268 bytes
    // Source: https://www.alex-ionescu.com/pe-trick-1-a-codeless-pe-binary-file-that-runs/
    public int MinValidSize => 252;
    bool IFormatHandler.SupportsNestedSignatures => true;
    public string[] ValidExt => ["exe", "dll", "sys", "scr", "ocx", "cpl", "mun", "mui", "drv", "winmd", "ax", "efi"];
    public bool IsValidHeader(ReadOnlySpan<byte> data) => data[0] == 'M' && data[1] == 'Z';

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => WinPeContext.Create(data);

    ReadOnlySpan<byte> IFormatHandler.ExtractSignature(IContext context, ReadOnlySpan<byte> data)
    {
        WinPeContext obj = (WinPeContext)context;

        if (obj.SecuritySize < WinCertificate.StructSize)
            return ReadOnlySpan<byte>.Empty;

        if (obj.SecurityVirtualAddress > (uint)data.Length || obj.SecuritySize > (uint)data.Length || obj.SecurityVirtualAddress + obj.SecuritySize > (uint)data.Length)
            return ReadOnlySpan<byte>.Empty;

        ReadOnlySpan<byte> winCertTable = data.Slice((int)obj.SecurityVirtualAddress, (int)obj.SecuritySize);

        // Docs/pe-format.md, "The Attribute Certificate Table (Image Only)" defines the WIN_CERTIFICATE layout.
        WinCertificate winCert = WinCertificate.Read(winCertTable);

        // We only support specific revisions and certificate types
        if ((winCert.Revision != 0x0100 && // WIN_CERT_REVISION_1_0
             winCert.Revision != 0x0200) || // WIN_CERT_REVISION_2_0
            winCert.CertificateType != 0x0002) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            return ReadOnlySpan<byte>.Empty;

        if (winCert.Length < WinCertificate.StructSize || winCert.Length > obj.SecuritySize)
            return ReadOnlySpan<byte>.Empty;

        ReadOnlySpan<byte> certWithPadding = winCertTable.Slice(WinCertificate.StructSize, checked((int)(winCert.Length - WinCertificate.StructSize)));

        // dwLength includes padding to an 8-byte boundary, but the SignedCms decoder expects the precise ASN.1 object.
        int asn1Length = Asn1Helper.GetAsn1SequenceEncodedLength(certWithPadding);

        // The image hash excludes the certificate table, so anything after the PKCS#7 structure is unauthenticated.
        // Like WinVerifyTrust with EnableCertPaddingCheck (CVE-2013-3900, advisory 2915720), only zero padding is allowed there.
        // This includes the table space after dwLength, as some signers only pad the directory size to eight bytes.
        if (certWithPadding[asn1Length..].ContainsAnyExcept((byte)0) || winCertTable[(int)winCert.Length..].ContainsAnyExcept((byte)0))
            throw new InvalidDataException("The certificate table contains non-zero data after the PKCS#7 signature.");

        return certWithPadding[..asn1Length];
    }

    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        // Docs/pe-format.md, Appendix A identifies the checksum and certificate exclusions.
        // "Calculating the PE Image Hash" (Docs/authenticode_pe.pdf, pp. 15-16) gives a simplified
        // section walk. Windows also hashes gaps between sections, so read the file in offset order.
        WinPeContext obj = (WinPeContext)context;

        using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);

        // Without a certificate table, everything up to the end of the file is hashed
        int end = obj.IsSigned ? (int)obj.SecurityVirtualAddress : data.Length;

        // Everything before the CheckSum field
        hasher.AppendData(data[..(int)obj.ChecksumOffset]);

        // Everything between the CheckSum field and the certificate table directory entry
        hasher.AppendData(data[((int)obj.ChecksumOffset + 4)..(int)obj.SecurityDirOffset]);

        // Everything after the certificate table directory entry, up to the certificate table
        hasher.AppendData(data[((int)obj.SecurityDirOffset + 8)..end]);

        // Signing pads the file to an 8-byte boundary before appending the certificate table, so an unsigned file is hashed as if that padding was present
        uint pad = Pad((uint)end, 8);

        if (pad > 0)
        {
            Span<byte> padding = stackalloc byte[(int)pad];
            padding.Clear();
            hasher.AppendData(padding);
        }

        return hasher.GetHashAndReset();
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        WinPeContext obj = (WinPeContext)context;

        //Remove the signature by zeroing the areas where the signature resides
        ZeroSignature(data, obj);

        return (int)obj.SecuritySize;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        Span<byte> data = allocation.GetSpan();
        byte[] encodedCms = (signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.")).Encode();

        // Docs/pe-format.md, "The Attribute Certificate Table (Image Only)". Align both the table
        // and its entries to eight bytes. Only the entry padding counts toward dwLength.
        int originalLength = data.Length;
        uint datLen = (uint)originalLength;
        datLen += Pad(datLen, 8);

        uint sigLen = (uint)encodedCms.Length;
        sigLen += Pad(sigLen, 8);

        //Set our allocation to the correct size
        allocation.SetLength(datLen + WinCertificate.StructSize + sigLen);
        data = allocation.GetSpan();

        data[originalLength..(int)datLen].Clear();

        //Create a span to contain the WIN_CERTIFICATE structure
        WinCertificate winCert = new WinCertificate
        {
            Length = WinCertificate.StructSize + sigLen,
            Revision = 0x0200, // WIN_CERT_REVISION_2_0
            CertificateType = 0x0002 // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        };

        Span<byte> span = data[(int)datLen..];
        winCert.Write(span);
        Span<byte> certSpan = span[WinCertificate.StructSize..(int)(WinCertificate.StructSize + sigLen)];
        encodedCms.CopyTo(certSpan);
        certSpan[encodedCms.Length..].Clear(); // Clear padding

        // Update the security directory entry
        WinPeContext obj = (WinPeContext)context;
        WriteUInt32LittleEndian(data[(int)obj.SecurityDirOffset..], datLen);
        WriteUInt32LittleEndian(data[(int)(obj.SecurityDirOffset + 4)..], WinCertificate.StructSize + sigLen);

        WriteUInt32LittleEndian(data[(int)obj.ChecksumOffset..], 0);
        WriteUInt32LittleEndian(data[(int)obj.ChecksumOffset..], ComputePeChecksum(data, obj.ChecksumOffset));
    }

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

        // Docs/authenticode_pe.pdf, "SignerInfo" and "SpcSpOpusInfo" (pp. 8-9, 11-12).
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

        // "SpcIndirectDataContent" and "SpcPeImageData" (Docs/authenticode_pe.pdf, pp. 9-10)
        // define the CMS content that carries the PE digest and its algorithm.
        // The flags are ignored when hashing. Windows (SignerSignEx3) sets none, so do the same.
        // Page hashes go in the SpcLink as a moniker (signtool /ph), otherwise it is an empty file name
        SpcLink link = formatOptions is PeFormatOptions { PageHashes: true }
            ? PageHashes.CreateLink((WinPeContext)context, data, signOptions.HashAlgorithm)
            : new SpcLink(File: new SpcString(Unicode: ""));

        SpcIndirectDataContent dataContent = new SpcIndirectDataContent(new SpcPeImageData(SpcPeImageFlags.None, link).Encode(),
            SpcPeImageData.ObjectIdentifier,
            signer.DigestAlgorithm,
            hash,
            null);

        return new Signature(AuthenticodeCms.Sign(dataContent, signer, signOptions.Silent), null);
    }

    // Page hashes that are present (signtool /ph) must match the image. WinVerifyTrust does not check them by default, but Windows code integrity refuses to
    // load a page whose hash does not match, so such a signature is broken.
    void IFormatHandler.CheckSignedContent(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        SpcIndirectDataContent content;
        SpcLink link;
        try
        {
            content = SpcIndirectDataContent.Decode(signedCms.ContentInfo.Content);
            if (content.DataType.Value != SpcPeImageData.ObjectIdentifier.Value || content.Data == null)
                return;

            link = SpcPeImageData.DecodeFile(content.Data);
        }
        catch (AsnContentException ex)
        {
            throw new InvalidDataException("The SpcPeImageData is malformed.", ex);
        }


        if (link.Moniker is not SpcSerializedObject moniker || !PageHashes.TryRead(moniker, OidHelper.OidToHashAlgorithm(content.DigestAlgorithm.Value!), out byte[] table, out HashAlgorithmName hash))
            return;

        if (!table.AsSpan().SequenceEqual(PageHashes.Compute((WinPeContext)context, data, hash)))
            throw new CryptographicException("The page hashes do not match the file content.");
    }

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
        => SpcIndirectDataContent.TryGetDigest(signedCms, out digest, out algo);

    private static void ZeroSignature(Span<byte> data, WinPeContext context)
    {
        //Zero the signature
        data.Slice((int)context.SecurityVirtualAddress, (int)context.SecuritySize).Clear();

        //NOTE: Could zero the checksum or recalculate it. However, .NET saves the compilation timestamp there, so we wouldn't get equality there anyway.

        //Zero the security directory entry (8 bytes)
        WriteInt64LittleEndian(data[(int)context.SecurityDirOffset..], 0);
    }

    private static uint ComputePeChecksum(ReadOnlySpan<byte> data, uint checksumOffset)
    {
        ulong checksum = 0;
        int offset = 0;

        while (offset + 1 < data.Length)
        {
            if (offset == checksumOffset)
            {
                offset += 4;
                continue;
            }

            checksum += ReadUInt16LittleEndian(data[offset..]);
            checksum = (checksum & 0xffff) + (checksum >> 16);
            offset += 2;
        }

        if (offset < data.Length)
        {
            checksum += data[offset];
            checksum = (checksum & 0xffff) + (checksum >> 16);
        }

        checksum = (checksum & 0xffff) + (checksum >> 16);
        checksum += (uint)data.Length;
        return (uint)checksum;
    }
}