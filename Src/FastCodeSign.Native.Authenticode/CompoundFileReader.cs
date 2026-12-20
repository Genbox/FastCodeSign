using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Genbox.FastCodeSign.Native.Authenticode;

/// <summary>Reads compound files (such as Windows Installer files) with Windows structured storage (StgOpenStorageEx).</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class CompoundFileReader
{
    private const uint STGM_READ = 0x0;
    private const uint STGM_SHARE_DENY_WRITE = 0x20;
    private const uint STGM_SHARE_EXCLUSIVE = 0x10;
    private const uint STGFMT_STORAGE = 0;
    private const uint STGTY_STORAGE = 1;
    private const uint STGTY_STREAM = 2;
    private const string Separator = "/";

    // Vtable slots, after the three of IUnknown
    private const int IStorageOpenStream = 4;
    private const int IStorageOpenStorage = 6;
    private const int IStorageEnumElements = 11;
    private const int IStorageStat = 17;
    private const int IEnumNext = 3;
    private const int IStreamRead = 3;

    /// <summary>All entries of the file, the root storage first, then each storage's entries in name order, depth first.</summary>
    public static IReadOnlyList<CompoundFileEntry> Read(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        Guid iid = new Guid("0000000B-0000-0000-C000-000000000046"); // IID_IStorage
        Check(StgOpenStorageEx(path, STGM_READ | STGM_SHARE_DENY_WRITE, STGFMT_STORAGE, 0, IntPtr.Zero, IntPtr.Zero, &iid, out IntPtr root), "StgOpenStorageEx");

        try
        {
            List<CompoundFileEntry> entries = [];
            STATSTG stat;
            Check(Call(root, IStorageStat, &stat, 1u), "IStorage.Stat");
            entries.Add(new CompoundFileEntry("", true, stat.clsid, []));
            ReadStorage(root, "", entries);
            return entries;
        }
        finally
        {
            Release(root);
        }
    }

    private static void ReadStorage(IntPtr storage, string prefix, List<CompoundFileEntry> entries)
    {
        IntPtr enumerator;
        Check(((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, IntPtr*, int>)VTable(storage, IStorageEnumElements))(storage, 0, IntPtr.Zero, 0, &enumerator), "IStorage.EnumElements");

        List<(string Name, uint Type, Guid Clsid)> children = [];

        try
        {
            STATSTG stat;
            uint fetched;

            while (((delegate* unmanaged[Stdcall]<IntPtr, uint, STATSTG*, uint*, int>)VTable(enumerator, IEnumNext))(enumerator, 1, &stat, &fetched) == 0 && fetched == 1)
            {
                children.Add((Marshal.PtrToStringUni(stat.pwcsName)!, stat.type, stat.clsid));
                Marshal.FreeCoTaskMem(stat.pwcsName);
            }
        }
        finally
        {
            Release(enumerator);
        }

        children.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));

        foreach ((string name, uint type, Guid clsid) in children)
        {
            string path = prefix.Length == 0 ? name : string.Concat(prefix, Separator, name);

            if (type == STGTY_STORAGE)
            {
                IntPtr child;
                fixed (char* pName = name)
                    Check(((delegate* unmanaged[Stdcall]<IntPtr, char*, IntPtr, uint, IntPtr, uint, IntPtr*, int>)VTable(storage, IStorageOpenStorage))(storage, pName, IntPtr.Zero, STGM_READ | STGM_SHARE_EXCLUSIVE, IntPtr.Zero, 0, &child), "IStorage.OpenStorage");

                try
                {
                    entries.Add(new CompoundFileEntry(path, true, clsid, []));
                    ReadStorage(child, path, entries);
                }
                finally
                {
                    Release(child);
                }
            }
            else if (type == STGTY_STREAM)
            {
                IntPtr stream;
                fixed (char* pName = name)
                    Check(((delegate* unmanaged[Stdcall]<IntPtr, char*, IntPtr, uint, uint, IntPtr*, int>)VTable(storage, IStorageOpenStream))(storage, pName, IntPtr.Zero, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stream), "IStorage.OpenStream");

                try
                {
                    entries.Add(new CompoundFileEntry(path, false, Guid.Empty, ReadStream(stream)));
                }
                finally
                {
                    Release(stream);
                }
            }
        }
    }

    private static byte[] ReadStream(IntPtr stream)
    {
        using MemoryStream result = new MemoryStream();
        byte[] buffer = new byte[65536];

        while (true)
        {
            uint read;
            fixed (byte* pBuffer = buffer)
                Check(((delegate* unmanaged[Stdcall]<IntPtr, byte*, uint, uint*, int>)VTable(stream, IStreamRead))(stream, pBuffer, (uint)buffer.Length, &read), "IStream.Read");

            if (read == 0)
                return result.ToArray();

            result.Write(buffer, 0, (int)read);
        }
    }

    private static int Call(IntPtr obj, int slot, STATSTG* stat, uint flag) => ((delegate* unmanaged[Stdcall]<IntPtr, STATSTG*, uint, int>)VTable(obj, slot))(obj, stat, flag);

    private static IntPtr VTable(IntPtr obj, int slot) => (*(IntPtr**)obj)[slot];

    private static void Release(IntPtr obj) => Marshal.Release(obj);

    private static void Check(int hr, string function)
    {
        if (hr < 0)
            throw new InvalidOperationException($"{function} failed with 0x{hr:X8}.");
    }

    [LibraryImport("ole32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int StgOpenStorageEx(string pwcsName, uint grfMode, uint stgfmt, uint grfAttrs, IntPtr pStgOptions, IntPtr reserved2, Guid* riid, out IntPtr ppObjectOpen);

    [StructLayout(LayoutKind.Sequential)]
    private struct STATSTG
    {
        public IntPtr pwcsName;
        public uint type;
        public ulong cbSize;
        public ulong mtime;
        public ulong ctime;
        public ulong atime;
        public uint grfMode;
        public uint grfLocksSupported;
        public Guid clsid;
        public uint grfStateBits;
        public uint reserved;
    }
}