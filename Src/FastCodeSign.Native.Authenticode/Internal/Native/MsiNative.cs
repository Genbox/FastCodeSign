#nullable enable

using System.Runtime.InteropServices;

namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native;

internal static partial class MsiNative
{
    private const string Msi = "msi.dll";

    internal const nint MSIDBOPEN_CREATE = 3;

    [LibraryImport(Msi, EntryPoint = "MsiOpenDatabaseW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiOpenDatabase(string szDatabasePath, IntPtr szPersist, out IntPtr phDatabase);

    [LibraryImport(Msi, EntryPoint = "MsiDatabaseOpenViewW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiDatabaseOpenView(IntPtr hDatabase, string szQuery, out IntPtr phView);

    [LibraryImport(Msi)]
    internal static partial uint MsiViewExecute(IntPtr hView, IntPtr hRecord);

    [LibraryImport(Msi)]
    internal static partial uint MsiDatabaseCommit(IntPtr hDatabase);

    [LibraryImport(Msi)]
    internal static partial uint MsiCloseHandle(IntPtr hAny);

    [LibraryImport(Msi)]
    internal static partial IntPtr MsiCreateRecord(uint cParams);

    [LibraryImport(Msi, EntryPoint = "MsiRecordSetStringW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiRecordSetString(IntPtr hRecord, uint iField, string szValue);

    [LibraryImport(Msi, EntryPoint = "MsiRecordSetStreamW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiRecordSetStream(IntPtr hRecord, uint iField, string szFilePath);

    [LibraryImport(Msi, EntryPoint = "MsiGetSummaryInformationW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiGetSummaryInformation(IntPtr hDatabase, string? szDatabasePath, uint uiUpdateCount, out IntPtr phSummaryInfo);

    [LibraryImport(Msi, EntryPoint = "MsiSummaryInfoSetPropertyW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint MsiSummaryInfoSetProperty(IntPtr hSummaryInfo, uint uiProperty, uint uiDataType, int iValue, IntPtr pftValue, string? szValue);

    [LibraryImport(Msi)]
    internal static partial uint MsiSummaryInfoPersist(IntPtr hSummaryInfo);
}