using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;

//https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cmsg_ctrl_del_signer_unauth_attr_para
[StructLayout(LayoutKind.Sequential)]
internal struct CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA
{
    public uint cbSize;
    public uint dwSignerIndex;
    public uint dwUnauthAttrIndex;
}