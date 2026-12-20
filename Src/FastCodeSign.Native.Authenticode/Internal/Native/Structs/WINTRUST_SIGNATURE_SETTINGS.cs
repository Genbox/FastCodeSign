using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Structs;

//https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings
[StructLayout(LayoutKind.Sequential)]
internal struct WINTRUST_SIGNATURE_SETTINGS
{
    internal const uint WSS_VERIFY_SPECIFIC = 0x00000001;
    internal const uint WSS_GET_SECONDARY_SIG_COUNT = 0x00000002;

    public uint cbStruct;
    public uint dwIndex;
    public uint dwFlags;
    public uint cSecondarySigs;
    public uint dwVerifiedSigIndex;
    public IntPtr pCryptoPolicy;
}