using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;

//https://learn.microsoft.com/en-us/windows/win32/api/mssip/ns-mssip-sip_dispatch_info
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SIP_DISPATCH_INFO
{
    public uint cbSize;
    public IntPtr hSIP;
    public delegate* unmanaged[Stdcall]<SIP_SUBJECTINFO*, uint*, uint, uint*, byte*, int> pfGet;
    public delegate* unmanaged[Stdcall]<SIP_SUBJECTINFO*, uint, uint*, uint, byte*, int> pfPut;
    public IntPtr pfCreate;
    public IntPtr pfVerify;
    public delegate* unmanaged[Stdcall]<SIP_SUBJECTINFO*, uint, int> pfRemove;
}