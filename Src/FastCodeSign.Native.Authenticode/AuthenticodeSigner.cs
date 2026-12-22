using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Native.Authenticode.Internal;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Enums;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Unions;

namespace Genbox.FastCodeSign.Native.Authenticode;

public static class AuthenticodeSigner
{
    private const uint E_FAIL = 0x80004005;
    private const uint E_INVALIDARG = 0x80070057;
    private static readonly SignCallback _signCallback = SignCallback; //Need this rooted so the GC does not collect it

    [SupportedOSPlatform("windows")]
    public static void SignFile(string path, X509Certificate2 signingCertificate, AsymmetricAlgorithm signingAlgorithm, HashAlgorithmName fileDigestAlgorithm, TimeStampConfiguration? timeStampConfig) => SignFile(path, signingCertificate, signingAlgorithm, fileDigestAlgorithm, timeStampConfig, null);

    /// <summary>Signs a file with SignerSignEx3.</summary>
    /// <param name="additionalCertificates">Certificates to add to the signature, such as intermediate CAs, as signtool /ac adds them.</param>
    /// <param name="appendSignature">
    /// Adds the signature as a nested signature of the existing one, as signtool /as does, instead of replacing it. SignerSignEx3 does not take SIG_APPEND together
    /// with a signing callback, so the signature is then made with the key of the certificate, as signtool makes it.
    /// </param>
    /// <param name="description">The description of the signed content, as signtool /d takes it.</param>
    /// <param name="descriptionUrl">A URL with more information about the signed content, as signtool /du takes it.</param>
    /// <param name="pageHashes">Includes page hashes in a PE signature, as signtool /ph does.</param>
    [SupportedOSPlatform("windows")]
    public static unsafe void SignFile(string path, X509Certificate2 signingCertificate, AsymmetricAlgorithm signingAlgorithm, HashAlgorithmName fileDigestAlgorithm, TimeStampConfiguration? timeStampConfig, IEnumerable<X509Certificate2>? additionalCertificates, bool appendSignature = false, string? description = null, Uri? descriptionUrl = null, bool pageHashes = false)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(signingCertificate);
        ArgumentNullException.ThrowIfNull(signingAlgorithm);

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Authenticode native signing is only supported on Windows.");

        if (!File.Exists(path))
            throw new FileNotFoundException(path);

        SPCEx3 flags = appendSignature ? SPCEx3.SIG_APPEND : SPCEx3.SIGN_CALLBACK_UNDOCUMENTED;
        if (pageHashes)
            flags |= SPCEx3.SPC_INC_PE_PAGE_HASHES_FLAG;

        using X509Certificate2? certificateWithKey = appendSignature && !signingCertificate.HasPrivateKey ? WithPrivateKey(signingCertificate, signingAlgorithm) : null;
        IntPtr certificateHandle = (certificateWithKey ?? signingCertificate).Handle;

        SIGNER_TIMESTAMP timeStampFlags = default;
        ReadOnlySpan<byte> timestampAlgorithmOid = null;
        string? timestampUrl = null;

        if (timeStampConfig != null)
        {
            switch (timeStampConfig.Type)
            {
                case TimeStampType.Authenticode:
                    timeStampFlags = SIGNER_TIMESTAMP.SIGNER_TIMESTAMP_AUTHENTICODE;
                    timestampAlgorithmOid = default;
                    timestampUrl = timeStampConfig.Url.OriginalString;
                    break;
                case TimeStampType.Rfc3161:
                    timeStampFlags = SIGNER_TIMESTAMP.SIGNER_TIMESTAMP_RFC3161;
                    timestampAlgorithmOid = OidHelper.HashAlgorithmToOidAsciiTerminated(timeStampConfig.DigestAlgorithm);
                    timestampUrl = timeStampConfig.Url.OriginalString;
                    break;
                default:
                    throw new InvalidOperationException("Invalid timestamp type.");
            }
        }

        int pathLength = path.Length + 1;
        Span<char> pathBuf = pathLength <= 512 ? stackalloc char[pathLength] : new char[pathLength];
        path.AsSpan().CopyTo(pathBuf);
        pathBuf[^1] = '\0';

        IntPtr store = IntPtr.Zero;

        if (additionalCertificates != null)
        {
            store = Win32Native.CertOpenStore(Win32Native.CERT_STORE_PROV_MEMORY, 0, IntPtr.Zero, 0, IntPtr.Zero);
            if (store == IntPtr.Zero)
                throw new InvalidOperationException($"CertOpenStore failed: {Marshal.GetLastPInvokeErrorMessage()}");

            foreach (X509Certificate2 certificate in additionalCertificates)
            {
                if (!Win32Native.CertAddCertificateContextToStore(store, certificate.Handle, Win32Native.CERT_STORE_ADD_ALWAYS, IntPtr.Zero))
                    throw new InvalidOperationException($"CertAddCertificateContextToStore failed: {Marshal.GetLastPInvokeErrorMessage()}");
            }
        }

        try
        {
            fixed (char* pTimestampUrl = timestampUrl)
            fixed (char* pPath = pathBuf)
            fixed (byte* pTimestampAlgorithmOid = timestampAlgorithmOid)
            fixed (char* pDescription = description)
            fixed (char* pDescriptionUrl = descriptionUrl?.OriginalString)
            {
                SIGNER_FILE_INFO fileInfo = new SIGNER_FILE_INFO(pPath, 0);
                uint subjectIndex = 0u;
                SIGNER_SUBJECT_INFO_UNION signerSubjectInfoUnion = new SIGNER_SUBJECT_INFO_UNION(&fileInfo);
                SIGNER_SUBJECT_INFO subjectInfo = new SIGNER_SUBJECT_INFO(&subjectIndex, SIGNER_SUBJECT.SIGNER_SUBJECT_FILE, signerSubjectInfoUnion);

                SIGNER_CERT_STORE_INFO storeInfo = new SIGNER_CERT_STORE_INFO(certificateHandle, store == IntPtr.Zero ? SIGNER_CERT_POLICY.SIGNER_CERT_POLICY_CHAIN : SIGNER_CERT_POLICY.SIGNER_CERT_POLICY_CHAIN | SIGNER_CERT_POLICY.SIGNER_CERT_POLICY_STORE, store);
                SIGNER_CERT signerCert = new SIGNER_CERT(SIGNER_CERT_CHOICE.SIGNER_CERT_STORE, new SIGNER_CERT_UNION(&storeInfo));

                SIGNER_ATTR_AUTHCODE authCodeStructure = new SIGNER_ATTR_AUTHCODE { pwszName = (IntPtr)pDescription, pwszInfo = (IntPtr)pDescriptionUrl };
                SIGNER_SIGNATURE_INFO signatureInfo = new SIGNER_SIGNATURE_INFO(OidHelper.HashAlgorithmToAlgId(fileDigestAlgorithm), SIGNER.SIGNER_AUTHCODE_ATTR, new SIGNER_SIGNATURE_INFO_UNION(&authCodeStructure));

                IntPtr context = IntPtr.Zero;

                IntPtr callbackPtr = Marshal.GetFunctionPointerForDelegate(_signCallback);
                SignContext ctx = new SignContext(signingAlgorithm, fileDigestAlgorithm);
                GCHandle gch = GCHandle.Alloc(ctx, GCHandleType.Normal);
                SIGNER_DIGEST_SIGN_INFO signCallbackInfo = new SIGNER_DIGEST_SIGN_INFO(callbackPtr, (IntPtr)gch);

                SipKind sipKind = GetSipKind(path);
                APPX_SIP_CLIENT_DATA appxClientData;
                void* sipData = null;
                Exception? cleanupException = null;

                try
                {
                    if (sipKind == SipKind.Appx)
                    {
                        flags &= ~SPCEx3.SPC_INC_PE_PAGE_HASHES_FLAG;
                        flags |= SPCEx3.SPC_EXC_PE_PAGE_HASHES_FLAG;

                        SIGNER_SIGN_EX3_PARAMS parameters = new SIGNER_SIGN_EX3_PARAMS(flags, timeStampFlags, &subjectInfo, &signerCert, &signatureInfo, &context, pTimestampUrl, pTimestampAlgorithmOid, &signCallbackInfo);
                        appxClientData = new APPX_SIP_CLIENT_DATA(&parameters);
                        sipData = &appxClientData;
                    }

                    int result = Win32Native.SignerSignEx3(flags, &subjectInfo, &signerCert, &signatureInfo, IntPtr.Zero, timeStampFlags, pTimestampAlgorithmOid, pTimestampUrl, IntPtr.Zero, sipData, &context, IntPtr.Zero, appendSignature ? null : &signCallbackInfo, IntPtr.Zero);

                    if (ctx.SignException != null)
                        throw new InvalidOperationException("Signing callback failed.", ctx.SignException);

                    if (result != 0)
                        throw new InvalidOperationException($"Signing failed with code {Marshal.GetPInvokeErrorMessage(result)}");
                }
                finally
                {
                    if (context != IntPtr.Zero && Win32Native.SignerFreeSignerContext(context) != 0)
                        cleanupException = new InvalidOperationException("Error happened while freeing signer context");

                    if (sipKind == SipKind.Appx && sipData != null)
                    {
                        IntPtr state = ((APPX_SIP_CLIENT_DATA*)sipData)->pAppxSipState;
                        if (state != IntPtr.Zero)
                            Marshal.Release(state); //State is an IUnknown COM interface pointer
                    }

                    if (gch.IsAllocated)
                        gch.Free();
                }

                if (cleanupException != null)
                    throw cleanupException;
            }
        }
        finally
        {
            if (store != IntPtr.Zero)
                Win32Native.CertCloseStore(store, 0);
        }
    }

    /// <summary>Timestamps the signature of a signed file with SignerTimeStampEx3, as signtool timestamp does.</summary>
    /// <param name="signatureIndex">The signature to timestamp, as signtool timestamp /tp takes it: 0 is the primary signature, and 1 and up its nested signatures.</param>
    [SupportedOSPlatform("windows")]
    public static unsafe void TimestampFile(string path, TimeStampConfiguration timeStampConfig, uint signatureIndex = 0)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(timeStampConfig);

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Authenticode native timestamping is only supported on Windows.");

        if (!File.Exists(path))
            throw new FileNotFoundException(path);

        SIGNER_TIMESTAMP flags;
        ReadOnlySpan<byte> algorithmOid = default;

        switch (timeStampConfig.Type)
        {
            case TimeStampType.Authenticode:
                flags = SIGNER_TIMESTAMP.SIGNER_TIMESTAMP_AUTHENTICODE;
                break;
            case TimeStampType.Rfc3161:
                flags = SIGNER_TIMESTAMP.SIGNER_TIMESTAMP_RFC3161;
                algorithmOid = OidHelper.HashAlgorithmToOidAsciiTerminated(timeStampConfig.DigestAlgorithm);
                break;
            default:
                throw new InvalidOperationException("Invalid timestamp type.");
        }

        string url = timeStampConfig.Url.OriginalString;

        fixed (char* pUrl = url)
        fixed (char* pPath = path + "\0")
        fixed (byte* pAlgorithmOid = algorithmOid)
        {
            SIGNER_FILE_INFO fileInfo = new SIGNER_FILE_INFO(pPath, 0);
            uint subjectIndex = 0u;
            SIGNER_SUBJECT_INFO subjectInfo = new SIGNER_SUBJECT_INFO(&subjectIndex, SIGNER_SUBJECT.SIGNER_SUBJECT_FILE, new SIGNER_SUBJECT_INFO_UNION(&fileInfo));
            IntPtr context = IntPtr.Zero;

            int result = Win32Native.SignerTimeStampEx3(flags, signatureIndex, &subjectInfo, pUrl, pAlgorithmOid, IntPtr.Zero, null, &context, IntPtr.Zero, IntPtr.Zero);

            if (context != IntPtr.Zero && Win32Native.SignerFreeSignerContext(context) != 0 && result == 0)
                throw new InvalidOperationException("Error happened while freeing signer context");

            if (result != 0)
                throw new InvalidOperationException($"Timestamping failed with code 0x{result:X8}: {Marshal.GetPInvokeErrorMessage(result)}");
        }
    }

    private static X509Certificate2 WithPrivateKey(X509Certificate2 certificate, AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => certificate.CopyWithPrivateKey(rsa),
        ECDsa ecdsa => certificate.CopyWithPrivateKey(ecdsa),
        _ => throw new ArgumentException("Only RSA and ECDSA keys are supported.", nameof(key))
    };

    private static SipKind GetSipKind(ReadOnlySpan<char> filePath)
    {
        string extension = Path.GetExtension(filePath.ToString());
        if (extension.Equals(".appx", StringComparison.OrdinalIgnoreCase) || extension.Equals(".eappx", StringComparison.OrdinalIgnoreCase) || extension.Equals(".appxbundle", StringComparison.OrdinalIgnoreCase) || extension.Equals(".eappxbundle", StringComparison.OrdinalIgnoreCase) || extension.Equals(".msix", StringComparison.OrdinalIgnoreCase) || extension.Equals(".emsix", StringComparison.OrdinalIgnoreCase) || extension.Equals(".msixbundle", StringComparison.OrdinalIgnoreCase) || extension.Equals(".emsixbundle", StringComparison.OrdinalIgnoreCase))
            return SipKind.Appx;

        return SipKind.None;
    }

    [SuppressMessage("Security", "S5542:Encryption algorithms should be used with secure mode and padding scheme", Justification = "Authenticode RSA signatures use PKCS#1 v1.5 padding by specification.")]
    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "Exceptions cannot cross the native caller. SignFile throws it again.")]
    private static uint SignCallback(IntPtr pCertContext, IntPtr pvExtra, uint algId, byte[] pDigestToSign, uint dwDigestToSign, ref CRYPT_BLOB_ARRAY blob)
    {
        GCHandle handle = GCHandle.FromIntPtr(pvExtra);
        SignContext ctx = (SignContext)handle.Target!;

        try
        {
            byte[] signature;

            switch (ctx.SigningAlgorithm)
            {
                case RSA rsa:
                    signature = rsa.SignHash(pDigestToSign, ctx.FileDigestAlgorithm, RSASignaturePadding.Pkcs1);
                    break;
                case ECDsa ecdsa:
                    // SignerSignEx3 embeds the bytes as the CMS signature value, which RFC 5753 defines as a DER ECDSA-Sig-Value, not IEEE P1363 r||s
                    signature = ecdsa.SignHash(pDigestToSign, DSASignatureFormat.Rfc3279DerSequence);
                    break;
                default:
                    return E_INVALIDARG;
            }

            // Allocate unmanaged buffer with LocalAlloc so SignerSignEx3 can free it
            IntPtr resultPtr = Win32Native.LocalAlloc(0 /* LMEM_FIXED */, (UIntPtr)signature.Length);

            if (resultPtr == IntPtr.Zero)
                return (uint)Marshal.GetLastWin32Error();

            Marshal.Copy(signature, 0, resultPtr, signature.Length);

            blob.pbData = resultPtr;
            blob.cbData = (uint)signature.Length;
            return 0;
        }
        catch (Exception ex)
        {
            // No exception may pass through the native caller, and a custom key can throw anything, such as the network errors of a remote key
            ctx.SignException = ex;
            return E_FAIL;
        }
    }

    private sealed class SignContext(AsymmetricAlgorithm alg, HashAlgorithmName digest)
    {
        public AsymmetricAlgorithm SigningAlgorithm { get; } = alg;
        public HashAlgorithmName FileDigestAlgorithm { get; } = digest;
        public Exception? SignException { get; set; }
    }
}