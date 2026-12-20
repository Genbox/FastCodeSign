using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;

//https://learn.microsoft.com/en-us/windows/win32/api/mssip/ns-mssip-sip_subjectinfo
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SIP_SUBJECTINFO
{
    public uint cbSize;
    public Guid* pgSubjectType;
    public IntPtr hFile;
    public char* pwsFileName;
    public char* pwsDisplayName;
    public uint dwReserved1;
    public uint dwIntVersion;
    public IntPtr hProv;
    public IntPtr DigestAlgorithmObjId;
    public uint DigestAlgorithmParametersSize;
    public IntPtr DigestAlgorithmParameters;
    public uint dwFlags;
    public uint dwEncodingType;
    public uint dwReserved2;
    public uint fdwCAPISettings;
    public uint fdwSecuritySettings;
    public uint dwIndex;
    public uint dwUnionChoice;
    public IntPtr union;
    public IntPtr pClientData;
}