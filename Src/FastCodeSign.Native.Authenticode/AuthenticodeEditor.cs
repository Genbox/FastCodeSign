using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;
using Microsoft.Win32.SafeHandles;

namespace Genbox.FastCodeSign.Native.Authenticode;

/// <summary>
/// Edits the signature of a signed file as signtool remove does: it reads the signature through the file's SIP, edits it with CryptMsgControl, encodes it again
/// with CryptMsgGetParam and writes it back through the SIP.
/// </summary>
[SupportedOSPlatform("windows")]
[SuppressMessage("Blocker Bug", "S3869:\"SafeHandle.DangerousGetHandle\" should not be called", Justification = "The handle outlives every call that uses it")]
public static class AuthenticodeEditor
{
    private static readonly Guid CatalogSubject = new Guid("DE351A43-8E59-11D0-8C47-00C04FC295EE"); // CRYPT_SUBJTYPE_CATALOG_IMAGE
    private static readonly Guid CabinetSubject = new Guid("C689AABA-8E78-11D0-8C47-00C04FC295EE"); // CRYPT_SUBJTYPE_CABINET_IMAGE

    /// <summary>Removes parts of the primary signature of a signed file.</summary>
    /// <param name="path">The signed file.</param>
    /// <param name="unsignedAttributes">Removes every unsigned attribute of the signer, such as timestamps and nested signatures, as signtool remove /u does.</param>
    /// <param name="keepCertificates">When set, removes every certificate that is not one of these (DER encoded), as signtool remove /c keeps only the signer's.</param>
    public static unsafe void RemoveSignatureParts(string path, bool unsignedAttributes, IReadOnlyCollection<byte[]>? keepCertificates)
    {
        ArgumentNullException.ThrowIfNull(path);

        // The WSH SIP reads and writes only through the handle
        using SafeFileHandle file = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
        IntPtr handle = file.DangerousGetHandle();

        if (!Win32Native.CryptSIPRetrieveSubjectGuid(path, handle, out Guid subject))
            throw new InvalidOperationException($"CryptSIPRetrieveSubjectGuid failed: {Marshal.GetLastPInvokeErrorMessage()}");

        SIP_DISPATCH_INFO dispatch = new SIP_DISPATCH_INFO { cbSize = (uint)sizeof(SIP_DISPATCH_INFO) };
        if (!Win32Native.CryptSIPLoad(subject, 0, &dispatch))
            throw new InvalidOperationException($"CryptSIPLoad failed: {Marshal.GetLastPInvokeErrorMessage()}");

        fixed (char* pPath = path)
        {
            SIP_SUBJECTINFO info = new SIP_SUBJECTINFO
            {
                cbSize = (uint)sizeof(SIP_SUBJECTINFO),
                pgSubjectType = &subject,
                hFile = handle,
                pwsFileName = pPath,
                dwEncodingType = Win32Native.X509_PKCS7_ENCODING
            };

            uint encoding = 0;
            uint size = 0;

            // The WSH SIP does not report the size without a buffer, so it gets one large enough for any signature
            if (dispatch.pfGet(&info, &encoding, 0, &size, null) == 0)
                size = 1 << 20;

            byte[] signature = new byte[size];

            fixed (byte* pSignature = signature)
            {
                if (dispatch.pfGet(&info, &encoding, 0, &size, pSignature) == 0)
                    throw new InvalidOperationException($"The SIP cannot read the signature: {Marshal.GetLastPInvokeErrorMessage()}");
            }

            byte[] edited = Edit(signature.AsSpan(0, (int)size), unsignedAttributes, keepCertificates);

            // The catalog SIP cannot remove or replace a signature, but a catalog is the signed message itself
            if (subject == CatalogSubject)
            {
                RandomAccess.SetLength(file, edited.Length);
                RandomAccess.Write(file, edited, 0);
                return;
            }

            // The PE SIP adds a signature as another certificate table entry, so the old one goes first. The cabinet SIP cannot remove a signature, but replaces it.
            if (dispatch.pfRemove(&info, 0) == 0 && subject != CabinetSubject)
                throw new InvalidOperationException($"The SIP cannot remove the signature: {Marshal.GetLastPInvokeErrorMessage()}");

            uint index = 0;

            fixed (byte* pEdited = edited)
            {
                if (dispatch.pfPut(&info, encoding, &index, (uint)edited.Length, pEdited) == 0)
                    throw new InvalidOperationException($"The SIP cannot write the signature: {Marshal.GetLastPInvokeErrorMessage()}");
            }
        }
    }

    private static unsafe byte[] Edit(ReadOnlySpan<byte> signature, bool unsignedAttributes, IReadOnlyCollection<byte[]>? keepCertificates)
    {
        IntPtr message = Win32Native.CryptMsgOpenToDecode(Win32Native.X509_PKCS7_ENCODING, 0, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (message == IntPtr.Zero)
            throw new InvalidOperationException($"CryptMsgOpenToDecode failed: {Marshal.GetLastPInvokeErrorMessage()}");

        try
        {
            fixed (byte* pSignature = signature)
            {
                if (!Win32Native.CryptMsgUpdate(message, pSignature, (uint)signature.Length, true))
                    throw new InvalidOperationException($"CryptMsgUpdate failed: {Marshal.GetLastPInvokeErrorMessage()}");
            }

            if (unsignedAttributes)
            {
                // CRYPT_ATTRIBUTES starts with the attribute count. A signer without unsigned attributes has no such parameter.
                uint size = 0;

                if (Win32Native.CryptMsgGetParam(message, Win32Native.CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, null, ref size))
                {
                    byte[] attributes = new byte[size];
                    uint count;

                    fixed (byte* pAttributes = attributes)
                    {
                        if (!Win32Native.CryptMsgGetParam(message, Win32Native.CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, pAttributes, ref size))
                            throw new InvalidOperationException($"CryptMsgGetParam failed: {Marshal.GetLastPInvokeErrorMessage()}");

                        count = *(uint*)pAttributes;
                    }

                    for (uint i = 0; i < count; i++)
                    {
                        CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA para = new CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA { cbSize = (uint)sizeof(CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA), dwSignerIndex = 0, dwUnauthAttrIndex = 0 };
                        if (!Win32Native.CryptMsgControl(message, 0, Win32Native.CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, &para))
                            throw new InvalidOperationException($"CryptMsgControl failed: {Marshal.GetLastPInvokeErrorMessage()}");
                    }
                }
            }

            if (keepCertificates != null)
            {
                uint count = 0;
                uint size = sizeof(uint);
                if (!Win32Native.CryptMsgGetParam(message, Win32Native.CMSG_CERT_COUNT_PARAM, 0, &count, ref size))
                    throw new InvalidOperationException($"CryptMsgGetParam failed: {Marshal.GetLastPInvokeErrorMessage()}");

                // Delete from the end, so the indices of the certificates still to be checked do not move
                for (long i = (long)count - 1; i >= 0; i--)
                {
                    uint index = (uint)i;
                    byte[] certificate = GetParam(message, Win32Native.CMSG_CERT_PARAM, index);
                    if (keepCertificates.Any(x => x.AsSpan().SequenceEqual(certificate)))
                        continue;

                    if (!Win32Native.CryptMsgControl(message, 0, Win32Native.CMSG_CTRL_DEL_CERT, &index))
                        throw new InvalidOperationException($"CryptMsgControl failed: {Marshal.GetLastPInvokeErrorMessage()}");
                }
            }

            return GetParam(message, Win32Native.CMSG_ENCODED_MESSAGE, 0);
        }
        finally
        {
            Win32Native.CryptMsgClose(message);
        }
    }

    private static unsafe byte[] GetParam(IntPtr message, uint param, uint index)
    {
        uint size = 0;
        if (!Win32Native.CryptMsgGetParam(message, param, index, null, ref size))
            throw new InvalidOperationException($"CryptMsgGetParam failed: {Marshal.GetLastPInvokeErrorMessage()}");

        byte[] data = new byte[size];

        fixed (byte* pData = data)
        {
            if (!Win32Native.CryptMsgGetParam(message, param, index, pData, ref size))
                throw new InvalidOperationException($"CryptMsgGetParam failed: {Marshal.GetLastPInvokeErrorMessage()}");
        }

        return data.AsSpan(0, (int)size).ToArray();
    }
}