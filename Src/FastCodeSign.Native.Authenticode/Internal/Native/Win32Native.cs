using System.Runtime.InteropServices;
using Genbox.FastCodeSign.Internal.Native.Enums;
using Genbox.FastCodeSign.Internal.Native.Structs;
using Genbox.FastCodeSign.Native.Authenticode;
using Microsoft.Win32.SafeHandles;

namespace Genbox.FastCodeSign.Internal.Native;

internal static partial class Win32Native
{
    private const string Kernel32 = "kernel32.dll";
    internal const string Wintrust = "wintrust.dll";
    private const string Crypt32 = "crypt32.dll";
    private const string Mssign32 = "mssign32.dll";
    internal const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    internal const uint X509_PKCS7_ENCODING = 0x00010001;
    internal const uint CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10;
    internal const uint CMSG_CERT_COUNT_PARAM = 11;
    internal const uint CMSG_CERT_PARAM = 12;
    internal const uint CMSG_ENCODED_MESSAGE = 29;
    internal const uint CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR = 9;
    internal const uint CMSG_CTRL_DEL_CERT = 11;
    internal const uint CERT_STORE_ADD_ALWAYS = 4;

    internal static readonly IntPtr CERT_STORE_PROV_MEMORY = 2;

    [LibraryImport(Crypt32, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int CertNameToStrW(uint dwCertEncodingType, ref CRYPT_BLOB_ARRAY pName, CERT_NAME_STR dwStrType, IntPtr psz, uint csz);

    // Parses a catalog definition file (CDF), as makecat does. The catalog is written when it is closed.
    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial IntPtr CryptCATCDFOpen(string pwszFilePath, IntPtr pfnParseError);

    [LibraryImport(Wintrust)]
    internal static partial IntPtr CryptCATCDFEnumMembersByCDFTagEx(IntPtr pCDF, IntPtr pwszPrevCDFTag, IntPtr pfnParseError, out IntPtr ppMember, [MarshalAs(UnmanagedType.Bool)]bool fContinueOnError, IntPtr pvReserved);

    [LibraryImport(Wintrust)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATCDFClose(IntPtr pCDF);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATCatalogInfoFromContext(SafeCatalogHandle hCatInfo, ref CATALOG_INFO psCatInfo, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial SafeCatalogHandle CryptCATAdminEnumCatalogFromHash(SafeContextHandle hCatAdmin, [In]byte[] pbHash, uint cbHash, int dwFlags, IntPtr phPrevCatInfo);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminAcquireContext(out SafeContextHandle phCatAdmin, in Guid pgSubsystem, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminAcquireContext2(out SafeContextHandle phCatAdmin, in Guid pgSubsystem, [MarshalAs(UnmanagedType.LPWStr)]string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminCalcHashFromFileHandle(SafeFileHandle hFile, ref uint pcbHash, [In]byte[]? pbHash, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminCalcHashFromFileHandle2(SafeContextHandle hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, [In]byte[]? pbHash, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminReleaseCatalogContext(SafeContextHandle hCatAdmin, IntPtr hCatInfo, int dwFlags);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial WinVerifyTrustResult WinVerifyTrust(IntPtr hWnd, in Guid pgActionID, in WINTRUST_DATA pWVTData);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, int idxSigner, [MarshalAs(UnmanagedType.Bool)]bool fCounterSigner, int idxCounterSigner);

    [LibraryImport(Wintrust, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial IntPtr LoadLibraryW(string lpFileName);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    internal static partial IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial IntPtr GetProcAddress(IntPtr hModule, string procName);

    [LibraryImport(Kernel32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FreeLibrary(IntPtr hModule);

    [LibraryImport(Mssign32)]
    internal static unsafe partial int SignerSignEx3(SPCEx3 dwFlags,
                                                     SIGNER_SUBJECT_INFO* pSubjectInfo,
                                                     SIGNER_CERT* pSignerCert,
                                                     SIGNER_SIGNATURE_INFO* pSignatureInfo,
                                                     IntPtr pProviderInfo,
                                                     SIGNER_TIMESTAMP dwTimestampFlags,
                                                     byte* pszTimestampAlgorithmOid,
                                                     char* pwszHttpTimeStamp,
                                                     IntPtr psRequest,
                                                     void* pSipData,
                                                     IntPtr* ppSignerContext,
                                                     IntPtr pCryptoPolicy,
                                                     SIGNER_DIGEST_SIGN_INFO* pSignInfo,
                                                     IntPtr pReserved);

    [LibraryImport(Crypt32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptSIPRetrieveSubjectGuid(string fileName, IntPtr hFileIn, out Guid pgSubject);

    [LibraryImport(Crypt32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptSIPLoad(in Guid pgSubject, uint dwFlags, SIP_DISPATCH_INFO* pSipDispatch);

    [LibraryImport(Crypt32, SetLastError = true)]
    internal static partial IntPtr CryptMsgOpenToDecode(uint dwMsgEncodingType, uint dwFlags, uint dwMsgType, IntPtr hCryptProv, IntPtr pRecipientInfo, IntPtr pStreamInfo);

    [LibraryImport(Crypt32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptMsgUpdate(IntPtr hCryptMsg, byte* pbData, uint cbData, [MarshalAs(UnmanagedType.Bool)]bool fFinal);

    [LibraryImport(Crypt32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptMsgGetParam(IntPtr hCryptMsg, uint dwParamType, uint dwIndex, void* pvData, ref uint pcbData);

    [LibraryImport(Crypt32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptMsgControl(IntPtr hCryptMsg, uint dwFlags, uint dwCtrlType, void* pvCtrlPara);

    [LibraryImport(Crypt32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptMsgClose(IntPtr hCryptMsg);

    // https://learn.microsoft.com/en-us/windows/win32/seccrypto/signertimestampex3
    [LibraryImport(Mssign32)]
    internal static unsafe partial int SignerTimeStampEx3(SIGNER_TIMESTAMP dwFlags,
                                                          uint dwIndex,
                                                          SIGNER_SUBJECT_INFO* pSubjectInfo,
                                                          char* pwszHttpTimeStamp,
                                                          byte* pszAlgorithmOid,
                                                          IntPtr psRequest,
                                                          void* pSipData,
                                                          IntPtr* ppSignerContext,
                                                          IntPtr pCryptoPolicy,
                                                          IntPtr pReserved);

    [DllImport("Mssign32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SignerSignEx2(SPC_FLAGS dwFlags, // DWORD
                                            IntPtr pSubjectInfo, // SIGNER_SUBJECT_INFO
                                            IntPtr pSignerCert, // SIGNER_CERT
                                            IntPtr pSignatureInfo, // SIGNER_SIGNATURE_INFO
                                            IntPtr pProviderInfo, // SIGNER_PROVIDER_INFO
                                            uint dwTimestampFlags, // DWORD
                                            string? pszTimestampAlgOid, // PCSTR
                                            string? pwszHttpTimeStamp, // LPCWSTR
                                            IntPtr psRequest, // PCRYPT_ATTRIBUTES
                                            IntPtr pSipData, // LPVOID
                                            out SIGNER_CONTEXT ppSignerContext, // SIGNER_CONTEXT
                                            IntPtr PCSTR, // PCERT_STRONG_SIGN_PARA
                                            IntPtr pReserved // PVOID
    );

    [LibraryImport(Crypt32, SetLastError = true)]
    internal static partial IntPtr CertOpenStore(IntPtr lpszStoreProvider, uint dwEncodingType, IntPtr hCryptProv, uint dwFlags, IntPtr pvPara);

    [LibraryImport(Crypt32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CertAddCertificateContextToStore(IntPtr hCertStore, IntPtr pCertContext, uint dwAddDisposition, IntPtr ppStoreContext);

    [LibraryImport(Crypt32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    [LibraryImport(Mssign32)]
    internal static partial int SignerFreeSignerContext(IntPtr pSignerContext);

    [LibraryImport(Kernel32, SetLastError = true)]
    internal static partial IntPtr LocalAlloc(uint uFlags, UIntPtr uBytes);

    [LibraryImport(Kernel32, SetLastError = true)]
    internal static partial IntPtr LocalFree(IntPtr hMem);

    [StructLayoutAttribute(LayoutKind.Sequential)]
    private struct SIGNER_CONTEXT
    {
        public uint cbSize;
        public uint cbBlob;
        public IntPtr pbBlob;
    }
}