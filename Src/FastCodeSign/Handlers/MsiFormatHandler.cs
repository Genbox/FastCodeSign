using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.Msi;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Handles Authenticode signatures in Windows Installer files (msi, msp, mst), as the Windows Installer SIP signs them: the signature is the \u0005DigitalSignature
/// stream of the root storage. Signing lays out the compound file anew, so the result holds the same streams as one Windows signs, but not the same bytes.
/// </summary>
public sealed class MsiFormatHandler : IFormatHandler
{
    // Version 2 says the signature also covers the metadata hash in MsiDigitalSignatureEx
    private static readonly SpcSipInfo SipInfo = new SpcSipInfo(2, new Guid("000C10F1-0000-0000-C000-000000000046"));

    public int MinValidSize => 512;
    public string[] ValidExt => ["msi", "msp", "mst"];
    public bool IsValidHeader(ReadOnlySpan<byte> data) => MsiContext.IsInstallerFile(data);

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => MsiContext.Create(data);

    ReadOnlySpan<byte> IFormatHandler.ExtractSignature(IContext context, ReadOnlySpan<byte> data)
    {
        CfbEntry? signature = ((MsiContext)context).Signature;
        if (signature == null)
            return ReadOnlySpan<byte>.Empty;

        int length = Asn1Helper.GetAsn1SequenceEncodedLength(signature.Data);
        if (signature.Data.AsSpan(length).ContainsAnyExcept((byte)0))
            throw new InvalidDataException("The installer file contains non-zero data after the PKCS#7 signature.");

        return signature.Data.AsSpan(0, length);
    }

    // The digest covers the streams of each storage in the order of their names' UTF-16 bytes, depth first, then the class of the storage. The signature
    // streams are left out. Windows also signs the metadata of the entries: it puts their hash in the MsiDigitalSignatureEx stream, which the digest starts
    // with. A file signed without that stream, as older Windows versions did, has a digest without it.
    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        MsiContext obj = (MsiContext)context;
        return ComputeDigest(obj.Root, hashAlgorithm, !obj.IsSigned || obj.Root.Children.Exists(x => x.Name == MsiContext.DigitalSignatureEx));
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        byte[] unsigned = ((MsiContext)context).WriteWithSignature(null);
        if (unsigned.Length > data.Length)
            throw new InvalidOperationException("The installer file grows when its signature is removed.");

        unsigned.CopyTo(data);
        data[unsigned.Length..].Clear();
        return data.Length - unsigned.Length;
    }

    long IFormatHandler.RemoveSignature(IContext context, IAllocation allocation)
    {
        byte[] unsigned = ((MsiContext)context).WriteWithSignature(null);
        long delta = allocation.GetSpan().Length - unsigned.Length;

        allocation.SetLength((uint)unsigned.Length);
        unsigned.CopyTo(allocation.GetSpan());
        return delta;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        byte[] encodedCms = (signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.")).Encode();
        MsiContext obj = (MsiContext)context;

        if (!SpcIndirectDataContent.TryGetDigest(signature.SignedCms, out byte[]? digest, out HashAlgorithmName hashAlgorithm))
            throw new InvalidDataException("The signature is not an Authenticode signature.");

        // A signature made without the metadata hash, as older Windows versions signed, must stay without it when it is written again, such as after a timestamp
        bool legacy = digest.AsSpan().SequenceEqual(ComputeDigest(obj.Root, hashAlgorithm, false));
        byte[] signed = obj.WriteWithSignature(encodedCms, legacy ? null : ComputeMetadataHash(obj.Root, hashAlgorithm));

        allocation.SetLength(checked((uint)signed.Length));
        signed.CopyTo(allocation.GetSpan());
    }

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner)
    {
        CmsSigner signer = AuthenticodeCms.CreateSigner(signOptions);
        configureSigner?.Invoke(signer);

        byte[] hash = ((IFormatHandler)this).ComputeHash(context, data, signOptions.HashAlgorithm);
        SpcIndirectDataContent dataContent = new SpcIndirectDataContent(SipInfo.Encode(), SpcSipInfo.ObjectIdentifier, signer.DigestAlgorithm, hash, null);

        return new Signature(AuthenticodeCms.Sign(dataContent, signer, signOptions.Silent), null);
    }

    // The digest covers the metadata hash as computed, so the MsiDigitalSignatureEx stream must hold that same hash, as Windows checks
    void IFormatHandler.CheckSignedContent(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        MsiContext obj = (MsiContext)context;
        CfbEntry? metadata = obj.Root.Children.Find(x => x.Type == CfbEntry.StreamType && x.Name == MsiContext.DigitalSignatureEx);

        if (metadata == null || !SpcIndirectDataContent.TryGetDigest(signedCms, out _, out HashAlgorithmName hashAlgorithm))
            return;

        if (!metadata.Data.AsSpan().SequenceEqual(ComputeMetadataHash(obj.Root, hashAlgorithm)))
            throw new CryptographicException("The metadata hash does not match the installer file.");
    }

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
        => SpcIndirectDataContent.TryGetDigest(signedCms, out digest, out algo);

    private static byte[] ComputeDigest(CfbEntry root, HashAlgorithmName hashAlgorithm, bool withMetadata)
    {
        using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);

        if (withMetadata)
            hasher.AppendData(ComputeMetadataHash(root, hashAlgorithm));

        HashStorage(hasher, root, true);
        return hasher.GetHashAndReset();
    }

    private static byte[] ComputeMetadataHash(CfbEntry root, HashAlgorithmName hashAlgorithm)
    {
        using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);
        HashMetadata(hasher, root, true);
        return hasher.GetHashAndReset();
    }

    // Each entry's name (none for the root), its class or for a stream the low half of its size, its state bits, and its times (none for the root), in the
    // order of the digest
    private static void HashMetadata(IncrementalHash hasher, CfbEntry storage, bool root)
    {
        AppendMetadata(hasher, storage);

        foreach (CfbEntry child in storage.Children.Order(HashOrder.Instance))
        {
            if (root && child.Name is MsiContext.DigitalSignature or MsiContext.DigitalSignatureEx)
                continue;

            if (child.Type == CfbEntry.StreamType)
                AppendMetadata(hasher, child);
            else
                HashMetadata(hasher, child, false);
        }
    }

    private static void AppendMetadata(IncrementalHash hasher, CfbEntry entry)
    {
        Span<byte> buffer = stackalloc byte[16];

        if (entry.Type != CfbEntry.RootType)
        {
            foreach (char c in entry.Name)
            {
                WriteUInt16LittleEndian(buffer, c);
                hasher.AppendData(buffer[..2]);
            }
        }

        if (entry.Type == CfbEntry.StreamType)
        {
            WriteUInt32LittleEndian(buffer, (uint)entry.Data.Length);
            hasher.AppendData(buffer[..4]);
        }
        else
            hasher.AppendData(entry.Clsid);

        WriteUInt32LittleEndian(buffer, entry.StateBits);
        hasher.AppendData(buffer[..4]);

        if (entry.Type != CfbEntry.RootType)
        {
            WriteUInt64LittleEndian(buffer, entry.CreationTime);
            WriteUInt64LittleEndian(buffer[8..], entry.ModifiedTime);
            hasher.AppendData(buffer);
        }
    }

    private static void HashStorage(IncrementalHash hasher, CfbEntry storage, bool root)
    {
        foreach (CfbEntry child in storage.Children.Order(HashOrder.Instance))
        {
            if (root && child.Name is MsiContext.DigitalSignature or MsiContext.DigitalSignatureEx)
                continue;

            if (child.Type == CfbEntry.StreamType)
                hasher.AppendData(child.Data);
            else
                HashStorage(hasher, child, false);
        }

        hasher.AppendData(storage.Clsid);
    }

    // The UTF-16 little-endian bytes of the names with their terminators, compared byte by byte, as the Windows Installer SIP orders them
    private sealed class HashOrder : IComparer<CfbEntry>
    {
        internal static readonly HashOrder Instance = new HashOrder();

        public int Compare(CfbEntry? x, CfbEntry? y)
        {
            string a = x!.Name + '\0';
            string b = y!.Name + '\0';

            for (int i = 0; i < Math.Min(a.Length, b.Length); i++)
            {
                int diff = (a[i] & 0xFF).CompareTo(b[i] & 0xFF);
                if (diff == 0)
                    diff = (a[i] >> 8).CompareTo(b[i] >> 8);

                if (diff != 0)
                    return diff;
            }

            return a.Length.CompareTo(b.Length);
        }
    }
}
