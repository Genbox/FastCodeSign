using System.Globalization;
using System.Runtime.Versioning;
using static Genbox.FastCodeSign.Native.Authenticode.Internal.Native.MsiNative;

namespace Genbox.FastCodeSign.Native.Authenticode;

/// <summary>Creates unsigned Windows Installer databases with msi.dll, as the Windows Installer tools do.</summary>
[SupportedOSPlatform("windows")]
public static class MsiWriter
{
    private const uint VT_I4 = 3;
    private const uint VT_LPSTR = 30;

    /// <summary>Creates a database.</summary>
    /// <param name="path">The database to create.</param>
    /// <param name="queries">SQL statements to run, such as CREATE TABLE and INSERT INTO.</param>
    /// <param name="streams">Streams to add to the _Streams table, by name and the file that holds their data.</param>
    /// <param name="storages">Sub-storages to add to the _Storages table, by name and the database file that holds them.</param>
    /// <param name="subject">The summary information subject, or null for none.</param>
    public static void Create(string path, IEnumerable<string> queries, IEnumerable<(string Name, string File)> streams, IEnumerable<(string Name, string File)> storages, string? subject)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(queries);
        ArgumentNullException.ThrowIfNull(streams);
        ArgumentNullException.ThrowIfNull(storages);

        Check(MsiOpenDatabase(path, MSIDBOPEN_CREATE, out IntPtr database), "MsiOpenDatabase");

        try
        {
            foreach (string query in queries)
                Execute(database, query, IntPtr.Zero);

            foreach ((string name, string file) in streams)
                ExecuteWithStream(database, "INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)", name, file);

            foreach ((string name, string file) in storages)
                ExecuteWithStream(database, "INSERT INTO `_Storages` (`Name`, `Data`) VALUES (?, ?)", name, file);

            Check(MsiGetSummaryInformation(database, null, 8, out IntPtr summary), "MsiGetSummaryInformation");

            try
            {
                Check(MsiSummaryInfoSetProperty(summary, 7, VT_LPSTR, 0, IntPtr.Zero, "Intel;1033"), "MsiSummaryInfoSetProperty"); // PID_TEMPLATE
                Check(MsiSummaryInfoSetProperty(summary, 9, VT_LPSTR, 0, IntPtr.Zero, "{12345678-1234-1234-1234-123456789012}"), "MsiSummaryInfoSetProperty"); // PID_REVNUMBER
                Check(MsiSummaryInfoSetProperty(summary, 14, VT_I4, 200, IntPtr.Zero, null), "MsiSummaryInfoSetProperty"); // PID_PAGECOUNT
                Check(MsiSummaryInfoSetProperty(summary, 15, VT_I4, 2, IntPtr.Zero, null), "MsiSummaryInfoSetProperty"); // PID_WORDCOUNT

                if (subject != null)
                    Check(MsiSummaryInfoSetProperty(summary, 3, VT_LPSTR, 0, IntPtr.Zero, subject), "MsiSummaryInfoSetProperty"); // PID_SUBJECT

                Check(MsiSummaryInfoPersist(summary), "MsiSummaryInfoPersist");
            }
            finally
            {
                _ = MsiCloseHandle(summary);
            }

            Check(MsiDatabaseCommit(database), "MsiDatabaseCommit");
        }
        finally
        {
            _ = MsiCloseHandle(database);
        }
    }

    private static void Execute(IntPtr database, string query, IntPtr record)
    {
        Check(MsiDatabaseOpenView(database, query, out IntPtr view), "MsiDatabaseOpenView");

        try
        {
            Check(MsiViewExecute(view, record), "MsiViewExecute");
        }
        finally
        {
            _ = MsiCloseHandle(view);
        }
    }

    private static void ExecuteWithStream(IntPtr database, string query, string name, string file)
    {
        IntPtr record = MsiCreateRecord(2);

        try
        {
            Check(MsiRecordSetString(record, 1, name), "MsiRecordSetString");
            Check(MsiRecordSetStream(record, 2, file), "MsiRecordSetStream");
            Execute(database, query, record);
        }
        finally
        {
            _ = MsiCloseHandle(record);
        }
    }

    private static void Check(uint error, string function)
    {
        if (error != 0)
            throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"{function} failed with error {error}."));
    }
}