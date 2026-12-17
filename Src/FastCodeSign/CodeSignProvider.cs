using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign;

public class CodeSignProvider
{
    private readonly string? _fileName;
    private readonly IFormatHandler _handler;

    internal CodeSignProvider(IFormatHandler handler, IAllocation allocation, string? fileName)
    {
        _handler = handler;
        _fileName = fileName;
        Allocation = allocation;
    }

    internal IAllocation Allocation { get; }

    public static CodeSignFileProvider FromFile(string filePath, IFormatHandler? handler = null, bool skipExtCheck = false)
    {
        FileAllocation allocation = new FileAllocation(filePath); //We don't dispose this here. Instead, we let CodeSignFileProvider do it

        string fileName = Path.GetFileName(filePath);
        string? ext = PathHelper.GetExt(fileName);

        try
        {
            ReadOnlySpan<byte> span = allocation.GetReadOnlySpan();

            if (handler == null)
                handler = GetFormatHandler(span, ext, skipExtCheck);
            else
                ValidateHandler(handler, span, ext, skipExtCheck);

            return new CodeSignFileProvider(handler, allocation, fileName);
        }
        catch
        {
            allocation.Dispose();
            throw;
        }
    }

    public static CodeSignBundleProvider FromBundle(string path, IBundleHandler? handler = null)
    {
        if (handler == null)
            handler = GetBundleHandler(path);
        else
            ValidateBundleHandler(handler, path);

        return new CodeSignBundleProvider(handler, path);
    }

    public static CodeSignProvider FromData(byte[] data, IFormatHandler? handler = null, string? fileName = null, bool skipExtCheck = false)
    {
        MemoryAllocation allocation = new MemoryAllocation(data);
        return FromAllocation(allocation, handler, fileName, skipExtCheck);
    }

    public static CodeSignProvider FromAllocation(IAllocation allocation, IFormatHandler? handler = null, string? fileName = null, bool skipExtCheck = false)
    {
        ArgumentNullException.ThrowIfNull(allocation);

        ReadOnlySpan<byte> span = allocation.GetReadOnlySpan();
        string? ext = fileName == null ? null : PathHelper.GetExt(fileName);

        if (handler == null)
            handler = GetFormatHandler(span, ext, skipExtCheck);
        else
            ValidateHandler(handler, span, ext, skipExtCheck);

        return new CodeSignProvider(handler, allocation, fileName);
    }

    public bool HasSignature()
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);
        return context.IsSigned;
    }

    public SignedCms? GetSignature() => GetSignatures().FirstOrDefault();

    /// <summary>Gets every embedded CMS signature. Universal Mach-O files return one CMS for each architecture.</summary>
    public IReadOnlyList<SignedCms> GetSignatures()
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);

        if (!context.IsSigned)
            return [];

        // An ad hoc signature has no CMS
        if (_handler.IsAdHocSigned(context, data))
            return [];

        IReadOnlyList<byte[]> signatureBytes = _handler.ExtractSignatures(context, data);
        List<SignedCms> signatures = new List<SignedCms>(signatureBytes.Count);

        for (int i = 0; i < signatureBytes.Count; i++)
            signatures.Add(DecodeSignature(context, data, signatureBytes[i], i));

        return signatures;
    }

    public bool HasValidSignature(SignedCms signedCms)
    {
        ArgumentNullException.ThrowIfNull(signedCms);

        ReadOnlySpan<byte> span = Allocation.GetReadOnlySpan();

        IContext context = _handler.GetContext(span);

        if (!context.IsSigned)
            throw new InvalidOperationException("The file is not signed.");

        try
        {
            // Only the public overload accepting a caller-supplied CMS needs to resolve its origin.
            int signatureIndex = SignatureVerification.FindSignatureIndex(_handler.ExtractSignatures(context, span), signedCms);
            if (signatureIndex < 0)
                return false;

            _handler.CheckEmbeddedSignature(context, span, signedCms, signatureIndex);
            if (!_handler.ExtractHashFromSignedCms(signedCms, out byte[]? expectedDigest, out HashAlgorithmName hashAlgorithm))
                return false;

            byte[] actualDigest = _handler.ComputeHash(context, span, hashAlgorithm, signatureIndex);
            if (!expectedDigest.SequenceEqual(actualDigest))
                return false;

            _handler.CheckSignedContent(context, span, signedCms);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies format/content integrity and then evaluates every CMS signer's certificate with managed X509 chain building.
    /// This is not equivalent to Windows WinVerifyTrust, macOS Gatekeeper, or any platform execution policy.
    /// </summary>
    public CodeSignVerificationResult VerifySignature(CodeSignVerificationOptions? options = null)
    {
        options ??= new CodeSignVerificationOptions();

        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);
        if (!context.IsSigned)
            return new CodeSignVerificationResult(SignatureIntegrityStatus.NotSigned, CertificateTrustStatus.NotChecked, [], "The file is not signed.");

        if (_handler.IsAdHocSigned(context, data))
            return VerifyAdHoc(context, data, options);

        SignatureVerification verification = new SignatureVerification(_handler, context, options);

        try
        {
            IReadOnlyList<byte[]> signatureBytes = _handler.ExtractSignatures(context, data);
            if (signatureBytes.Count == 0 || signatureBytes.Any(static signature => signature.Length == 0))
                return new CodeSignVerificationResult(SignatureIntegrityStatus.Invalid, CertificateTrustStatus.NotChecked, [], "The signature is empty.");

            SignedCms[] signatures = new SignedCms[signatureBytes.Count];
            for (int i = 0; i < signatures.Length; i++)
            {
                SignedCms signedCms = DecodeSignature(context, data, signatureBytes[i], i);
                signatures[i] = signedCms;
                if (!_handler.ExtractHashFromSignedCms(signedCms, out byte[]? expectedDigest, out HashAlgorithmName hashAlgorithm) || !expectedDigest.SequenceEqual(_handler.ComputeHash(context, data, hashAlgorithm, i)))
                    return new CodeSignVerificationResult(SignatureIntegrityStatus.Invalid, CertificateTrustStatus.NotChecked, [], "The signed digest does not match the file content.");

                _handler.CheckSignedContent(context, data, signedCms);
            }

            int index = options.SignatureIndex ?? 0;

            for (int i = 0; i < signatures.Length; i++)
            {
                if (index == 0)
                {
                    verification.VerifyCms(data, signatures[i], i, 0, false);
                    continue;
                }

                SignedCms? selected = SignatureVerification.SelectSignature(signatures[i], index);
                if (selected == null)
                    return new CodeSignVerificationResult(SignatureIntegrityStatus.NotSigned, CertificateTrustStatus.NotChecked, [], $"The file has no signature at index {index}.");

                verification.VerifyCms(data, selected, i, 0, true);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException or ArgumentException)
        {
            return new CodeSignVerificationResult(SignatureIntegrityStatus.Invalid, CertificateTrustStatus.NotChecked, [], ex.Message);
        }

        List<SignerVerificationResult> signers = verification.Results;
        CertificateTrustStatus trustStatus = signers.Count != 0 && signers.TrueForAll(static signer => signer.TrustStatus == CertificateTrustStatus.Trusted)
            ? CertificateTrustStatus.Trusted
            : CertificateTrustStatus.Untrusted;
        // A timestamp that is present but does not verify makes the signature invalid, as WinVerifyTrust does: it is evidence of tampering.
        // A missing timestamp does not, and an untrusted timestamp authority is a trust problem, not an integrity one.
        TimestampVerificationResult? brokenTimestamp = signers.SelectMany(static signer => signer.Timestamps).FirstOrDefault(static timestamp => timestamp.Status == TimestampVerificationStatus.Invalid);
        if (brokenTimestamp != null)
            return new CodeSignVerificationResult(SignatureIntegrityStatus.Invalid, trustStatus, signers, $"A timestamp does not verify: {brokenTimestamp.Diagnostic}");

        return new CodeSignVerificationResult(SignatureIntegrityStatus.Valid, trustStatus, signers, null);
    }

    /// <summary>An ad hoc signature has no certificate to trust and no nested signatures: only its CodeDirectories can be checked against the file.</summary>
    private CodeSignVerificationResult VerifyAdHoc(IContext context, ReadOnlySpan<byte> data, CodeSignVerificationOptions options)
    {
        if (options.SignatureIndex is > 0)
            return new CodeSignVerificationResult(SignatureIntegrityStatus.NotSigned, CertificateTrustStatus.NotChecked, [], $"The file has no signature at index {options.SignatureIndex}.");

        try
        {
            _handler.CheckAdHocSignature(context, data);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException or ArgumentException or NotSupportedException)
        {
            return new CodeSignVerificationResult(SignatureIntegrityStatus.Invalid, CertificateTrustStatus.NotChecked, [], ex.Message);
        }

        return new CodeSignVerificationResult(SignatureIntegrityStatus.Valid, CertificateTrustStatus.NoCertificate, [], "The signature is ad hoc: it has no certificate.");
    }

    public byte[] ComputeHash(HashAlgorithmName? hashAlgorithm = null)
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);
        return _handler.ComputeHash(context, data, hashAlgorithm ?? HashAlgorithmName.SHA256);
    }

    /// <summary>Removes the current signature immediately. This low-level operation mutates the provider allocation.</summary>
    public bool TryRemoveSignature(bool truncate)
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);

        if (!context.IsSigned)
            return false;

        if (truncate)
            _handler.RemoveSignature(context, Allocation);
        else
            _handler.RemoveSignature(context, Allocation.GetSpan());

        return true;
    }

    public Signature CreateSignature(SignOptions signOptions, IFormatOptions? formatOptions = null, Action<CmsSigner>? configureSigner = null)
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);

        if (context.IsSigned)
            throw new InvalidOperationException("The file already contains a signature.");

        return _handler.CreateSignature(context, data, signOptions, formatOptions, configureSigner, _fileName);
    }

    private Signature CreateNestedSignature(SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner)
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        return _handler.CreateNestedSignature(_handler.GetContext(data), data, signOptions, formatOptions, configureSigner, _fileName);
    }

    /// <summary>Writes a signature immediately. This low-level operation mutates the provider allocation.</summary>
    public void WriteSignature(Signature signature)
    {
        ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
        IContext context = _handler.GetContext(data);

        if (context.IsSigned)
            throw new InvalidOperationException("The file already contains a signature.");

        _handler.WriteSignature(context, Allocation, signature);
    }

    /// <summary>
    /// Creates, optionally timestamps, and writes a signature. Replacement is staged in memory so the allocation is not changed until the complete replacement is ready.
    /// </summary>
    public async Task SignAsync(SignOptions signOptions, IFormatOptions? formatOptions = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signOptions);
        await ModifyStagedAsync(provider => provider.SignStagedAsync(signOptions, formatOptions, cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Timestamps the signature of a signed file, as signtool timestamp does: the timestamp the signature has, RFC 3161 or legacy Authenticode, is replaced. The
    /// change is staged in memory, as <see cref="SignAsync" /> stages it. Only Authenticode signatures (PE files, scripts and catalogs) can be timestamped after signing.
    /// </summary>
    /// <param name="timestampOptions">The timestamp authority to ask.</param>
    /// <param name="signatureIndex">The signature to timestamp, as signtool timestamp /tp takes it: 0 is the primary signature, and 1 and up its nested signatures, the most recently appended first.</param>
    /// <param name="cancellationToken">Cancels the timestamp request.</param>
    public async Task TimestampAsync(TimestampOptions timestampOptions, int signatureIndex = 0, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(timestampOptions);
        await ModifyStagedAsync(provider => provider.TimestampStagedAsync(timestampOptions, signatureIndex, cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    private async Task ModifyStagedAsync(Func<CodeSignProvider, Task> modify, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        CodeSignProvider stagedProvider = CreateStaged();
        await modify(stagedProvider).ConfigureAwait(false);
        CommitStaged(stagedProvider);
    }

    /// <summary>
    /// Removes parts of the signature of a signed file, as signtool remove /u and /c do: the unsigned attributes of the signer, which hold its timestamp and nested
    /// signatures, and the certificates other than the signer's. The change is staged in memory, as <see cref="SignAsync" /> stages it. Only Authenticode signatures
    /// (PE files, scripts and catalogs) can be edited.
    /// </summary>
    public void RemoveSignatureParts(SignatureParts parts)
    {
        CodeSignProvider stagedProvider = CreateStaged();
        stagedProvider.RemoveSignaturePartsStaged(parts);
        CommitStaged(stagedProvider);
    }

    internal void RemoveSignaturePartsStaged(SignatureParts parts)
    {
        SignedCms signedCms = GetSignature() ?? throw new InvalidOperationException("The file is not signed.");

        if (signedCms.ContentInfo.ContentType.Value is not (OidConstants.SpcIndirectData or OidConstants.CertificateTrustList))
            throw new NotSupportedException("Only Authenticode signatures can be edited.");

        if ((parts & SignatureParts.UnsignedAttributes) != SignatureParts.None)
        {
            for (int i = 0; i < signedCms.SignerInfos.Count; i++)
            {
                foreach (CryptographicAttributeObject attribute in signedCms.SignerInfos[i].UnsignedAttributes.Cast<CryptographicAttributeObject>().ToArray())
                {
                    foreach (AsnEncodedData value in attribute.Values)
                        signedCms.SignerInfos[i].RemoveUnsignedAttribute(value);
                }
            }

            signedCms = AuthenticodeCms.RemoveEmptyUnsignedAttributes(signedCms);
        }

        if ((parts & SignatureParts.Certificates) != SignatureParts.None)
        {
            byte[][] signers = signedCms.SignerInfos.Cast<SignerInfo>().Select(static x => x.Certificate?.RawData).OfType<byte[]>().ToArray();

            foreach (X509Certificate2 certificate in signedCms.Certificates.Cast<X509Certificate2>().ToArray())
            {
                if (!signers.Any(x => x.AsSpan().SequenceEqual(certificate.RawData)))
                    signedCms.RemoveCertificate(certificate);
            }
        }

        TryRemoveSignature(true);
        WriteSignature(new Signature(signedCms, null));
    }

    private CodeSignProvider CreateStaged() => new CodeSignProvider(_handler, new MemoryAllocation(Allocation.GetSpan().ToArray()), _fileName);

    private void CommitStaged(CodeSignProvider stagedProvider)
    {
        MemoryAllocation stagedAllocation = (MemoryAllocation)stagedProvider.Allocation;

        if (Allocation is MemoryAllocation memory)
        {
            memory.ReplaceWith(stagedAllocation);
            return;
        }

        Allocation.SetLength((uint)stagedAllocation.Data.Length);
        stagedAllocation.Data.Span.CopyTo(Allocation.GetSpan());
    }

    internal async Task SignStagedAsync(SignOptions signOptions, IFormatOptions? formatOptions, CancellationToken cancellationToken)
    {
        // Like signtool /as, which Windows refuses for formats whose SIP cannot nest signatures, such as PowerShell scripts, even when they are unsigned
        if (signOptions.ExistingSignatureBehavior == ExistingSignatureBehavior.Append && !_handler.SupportsNestedSignatures)
            throw new NotSupportedException("The format cannot hold more than one signature.");

        SignedCms? appendTo = null;

        if (HasSignature())
        {
            if (signOptions.ExistingSignatureBehavior == ExistingSignatureBehavior.Fail)
                throw new InvalidOperationException("The file already contains a signature.");

            if (signOptions.ExistingSignatureBehavior == ExistingSignatureBehavior.Append)
                appendTo = GetSignature();

            // What the new signature keeps from the old one (codesign --preserve-metadata) must be read before it is removed
            ReadOnlySpan<byte> data = Allocation.GetReadOnlySpan();
            formatOptions = _handler.PreserveMetadata(_handler.GetContext(data), data, formatOptions);

            TryRemoveSignature(true);
        }

        // Windows numbers each nested signature with a signed PKCS #9 sequenceNumber attribute (RFC 2985 section 5.6), counting from 1
        Action<CmsSigner>? configureSigner = null;
        if (appendTo != null)
        {
            int sequenceNumber = appendTo.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>().Where(x => x.Oid.Value == OidConstants.MsNestedSignature).Sum(x => x.Values.Count) + 1;
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.WriteInteger(sequenceNumber);
            byte[] encoded = writer.Encode();
            configureSigner = signer => signer.SignedAttributes.Add(new AsnEncodedData(OidConstants.SequenceNumber, encoded));
        }

        Signature signature = appendTo != null ? CreateNestedSignature(signOptions, formatOptions, configureSigner) : CreateSignature(signOptions, formatOptions, configureSigner);
        if (signOptions.Timestamp != null)
            await signature.ApplyTimestampAsync(signOptions.Timestamp, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        // Like signtool /as, add the new signature to the unsigned Ms-SpcNestedSignature attribute of the first signer, which its signature does not cover.
        // A second nested signature becomes another value of that attribute.
        if (appendTo != null)
        {
            appendTo.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(OidConstants.MsNestedSignature, (signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.")).Encode()));
            signature = new Signature(appendTo, null);
        }

        WriteSignature(signature);
    }

    internal async Task TimestampStagedAsync(TimestampOptions timestampOptions, int signatureIndex, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(signatureIndex);

        SignedCms signedCms = GetSignature() ?? throw new InvalidOperationException("The file is not signed.");

        // A Mach-O signature reserves its space when the file is signed, so a timestamp can only be added then
        if (signedCms.ContentInfo.ContentType.Value is not (OidConstants.SpcIndirectData or OidConstants.CertificateTrustList))
            throw new NotSupportedException("Only Authenticode signatures can be timestamped after signing.");

        // Like SignerTimeStampEx3, index 0 is the primary signature and 1 and up its nested signatures, the most recently appended first
        SignerInfo primary = signedCms.SignerInfos[0];
        AsnEncodedData[] nested = NestedSignatures.GetInIndexOrder(primary);

        if (signatureIndex > nested.Length)
            throw new ArgumentOutOfRangeException(nameof(signatureIndex), signatureIndex, $"The file has {nested.Length + 1} signatures.");

        SignedCms target = signedCms;
        if (signatureIndex > 0)
        {
            target = new SignedCms();
            target.Decode(nested[signatureIndex - 1].RawData);
        }

        // Windows replaces the timestamp a signature has, whether RFC 3161 or a legacy PKCS #9 countersignature
        for (int i = 0; i < target.SignerInfos.Count; i++)
        {
            foreach (CryptographicAttributeObject attribute in target.SignerInfos[i].UnsignedAttributes.Cast<CryptographicAttributeObject>().ToArray())
            {
                if (attribute.Oid.Value is not (OidConstants.MsCounterSign or OidConstants.CounterSignature))
                    continue;

                foreach (AsnEncodedData value in attribute.Values)
                    target.SignerInfos[i].RemoveUnsignedAttribute(value);
            }
        }

        await SignatureExtensions.ApplyTimestampAsync([target], timestampOptions, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        if (signatureIndex > 0)
        {
            primary.RemoveUnsignedAttribute(nested[signatureIndex - 1]);
            signedCms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(OidConstants.MsNestedSignature, target.Encode()));
        }

        TryRemoveSignature(true);
        WriteSignature(new Signature(signedCms, null));
    }

    private SignedCms DecodeSignature(IContext context, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBytes, int index)
    {
        if (AsnDecoder.TryReadEncodedValue(signatureBytes, AsnEncodingRules.BER, out Asn1Tag tag, out _, out _, out int bytesConsumed))
        {
            if (!tag.HasSameClassAndValue(Asn1Tag.Sequence))
                throw new InvalidDataException("The ASN.1 structure is invalid");
            if (signatureBytes.Length != bytesConsumed)
                throw new InvalidDataException("There is trailing data after the ASN.1 structure");
        }

        SignedCms signedCms = new SignedCms();
        signedCms.Decode(signatureBytes);
        _handler.CheckEmbeddedSignature(context, data, signedCms, index);
        return signedCms;
    }

    private static IFormatHandler GetFormatHandler(ReadOnlySpan<byte> span, string? ext, bool skipExtCheck)
    {
        IFormatHandler? factory = FormatHandlerFactory.Get(span, ext, skipExtCheck);

        if (factory == null)
            throw new InvalidOperationException("Unable to find a valid handler");

        return factory;
    }

    private static IBundleHandler GetBundleHandler(string path)
    {
        IBundleHandler? factory = BundleHandlerFactory.Get(path);

        if (factory == null)
            throw new InvalidOperationException("Unable to find a valid handler");

        return factory;
    }

    private static void ValidateHandler(IFormatHandler handler, ReadOnlySpan<byte> span, string? ext, bool skipExtCheck)
    {
        if (span.Length < handler.MinValidSize)
            throw new InvalidDataException($"The provided data is {span.Length} bytes. The data must be at least {handler.MinValidSize} bytes.");

        if (!skipExtCheck && ext != null && handler.ValidExt.Length != 0 && !handler.ValidExt.Contains(ext))
            throw new InvalidDataException($"The extension '{ext}' is not valid.");

        if (!handler.IsValidHeader(span))
            throw new InvalidDataException("The header is not valid.");
    }

    private static void ValidateBundleHandler(IBundleHandler handler, string path)
    {
        if (!handler.IsBundlePath(path))
            throw new InvalidDataException($"The provided handler does not support the files in '{path}'");
    }
}