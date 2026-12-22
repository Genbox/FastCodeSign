using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Helpers;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class CodeIdentifier
{
    /// <summary>
    /// The identifier codesign uses when it is not given one (Signer::prepare in Security): the prefix is added to an implicit identifier without a dot, and ad hoc
    /// code whose identifier still has no dot gets "-" and its unique name, so different programs of the same name do not share an identifier.
    /// </summary>
    internal static string Implicit(string identifier, string? prefix, bool adHoc, ReadOnlySpan<byte> file)
    {
        if (!identifier.Contains('.', StringComparison.Ordinal) && prefix != null)
            identifier = prefix + identifier;

        if (!identifier.Contains('.', StringComparison.Ordinal) && adHoc)
            identifier += "-" + UniqueName(file);

        return identifier;
    }

    /// <summary>As <see cref="Implicit(string, string?, bool, ReadOnlySpan{byte})" />, for the code in a file, which is only read when its unique name is needed.</summary>
    internal static string Implicit(string identifier, string? prefix, bool adHoc, string path)
    {
        if (!adHoc || identifier.Contains('.', StringComparison.Ordinal) || prefix?.Contains('.', StringComparison.Ordinal) == true)
            return Implicit(identifier, prefix, false, []);

        using FileAllocation file = new FileAllocation(path, true);
        return Implicit(identifier, prefix, true, file.GetReadOnlySpan());
    }

    /// <summary>
    /// Security's MachORep::identificationFor, in hex: "UUID" and the LC_UUID of the code, or else the SHA-1 of its header and load commands. In a universal file,
    /// codesign reads the slice of the host's architecture, so the slice of the architecture this process runs on is used, or else the first.
    /// </summary>
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Apple's identification of code without a UUID is a SHA-1 hash.")]
    [SuppressMessage("Security", "S4790:Using weak hashing algorithms is security-sensitive", Justification = "Apple's identification of code without a UUID is a SHA-1 hash.")]
    internal static string UniqueName(ReadOnlySpan<byte> file)
    {
        ReadOnlySpan<byte> data = HostSlice(file);
        MachOContext context = MachOContext.Create(data);

        if (context.UuidCommand is {} uuidCommand)
        {
            (int offset, uint size) = uuidCommand;
            if (size != 24)
                throw new InvalidDataException("The LC_UUID load command has an invalid size.");

            return "55554944" + Convert.ToHexStringLower(data.Slice(offset + 8, 16)); // "UUID"
        }

        // Security hashes sizeof(mach_header), 28 bytes, even for a 64-bit file, whose header has 4 more bytes before the load commands
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        hash.AppendData(data[..28]);
        int commands = context.Is64Bit ? 32 : 28;
        hash.AppendData(data.Slice(commands, checked((int)context.MachHeader.SizeOfCommands)));
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>The slice codesign reads identification from (Universal::architecture): the one of the host's architecture, here the one this process runs on, or else the first.</summary>
    internal static ReadOnlySpan<byte> HostSlice(ReadOnlySpan<byte> file)
    {
        Models.MachObject[] slices = MachObjectHelper.GetMachObjects(file);
        return slices.Length == 0 ? file : slices[HostSliceIndex(slices)].GetSpan(file);
    }

    internal static int HostSliceIndex(Models.MachObject[] slices)
    {
        CpuType native = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => CpuType.ARM64,
            Architecture.X86 => CpuType.X86,
            _ => CpuType.X86_64
        };

        return Math.Max(Array.FindIndex(slices, x => x.CpuType == native), 0);
    }

    /// <summary>
    /// The identifier codesign gives code from its file name, as Apple's DiskRep::canonicalIdentifier does: the last extension is removed unless it is numeric, and
    /// of the numeric suffixes only the first is kept ("libz.1.2.3.dylib" becomes "libz.1", "foo2.3" becomes "foo2", "libz.so.1" stays as it is). A name that
    /// starts with a digit or a dot keeps its numeric suffixes. When that leaves nothing (".hidden"), the file name is used, since an identifier cannot be empty.
    /// </summary>
    internal static string FromFileName(string fileName)
    {
        string s = Path.GetFileName(fileName);

        int p = s.LastIndexOf('.');
        if (p >= 0 && p + 1 < s.Length && !char.IsAsciiDigit(s[p + 1]))
            s = s[..p];

        if (s.Length == 0)
            return Path.GetFileName(fileName);

        if (IsDigitOrDot(s[0]))
            return s;

        p = s.Length - 1;
        while (IsDigitOrDot(s[p]))
            p--;

        p++;
        if (p < s.Length && s[p] == '.')
            p++;

        while (p < s.Length && char.IsAsciiDigit(s[p]))
            p++;

        return s[..p];

        static bool IsDigitOrDot(char c) => char.IsAsciiDigit(c) || c == '.';
    }
}