using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Native;

namespace Genbox.FastCodeSign.Native.Authenticode;

/// <summary>Creates unsigned catalog files with the Windows catalog definition API, as makecat does.</summary>
[SupportedOSPlatform("windows")]
public static class CatalogWriter
{
    /// <summary>Creates the catalog that a catalog definition file (CDF) describes, at the name and in the directory its [CatalogHeader] gives.</summary>
    public static void Create(string cdfPath)
    {
        ArgumentNullException.ThrowIfNull(cdfPath);

        IntPtr cdf = Win32Native.CryptCATCDFOpen(cdfPath, IntPtr.Zero);
        if (cdf == IntPtr.Zero)
            throw new InvalidOperationException($"CryptCATCDFOpen failed: {Marshal.GetLastPInvokeErrorMessage()}");

        // Each call hashes the next member file and adds it to the catalog
        IntPtr tag = IntPtr.Zero;
        do
            tag = Win32Native.CryptCATCDFEnumMembersByCDFTagEx(cdf, tag, IntPtr.Zero, out _, false, IntPtr.Zero);
        while (tag != IntPtr.Zero);

        if (!Win32Native.CryptCATCDFClose(cdf))
            throw new InvalidOperationException($"CryptCATCDFClose failed: {Marshal.GetLastPInvokeErrorMessage()}");
    }
}