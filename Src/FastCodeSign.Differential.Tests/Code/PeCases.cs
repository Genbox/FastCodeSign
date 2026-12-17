using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>The PE inputs: the repository fixtures with every key and digest, edge-case variants, and a sample of the PE files in this machine's System32.</summary>
[SupportedOSPlatform("windows")]
internal static class PeCases
{
    private const int CorpusMaxSize = 2 * 1024 * 1024;

    private static readonly Lazy<Dictionary<string, SigningCase>> All = new Lazy<Dictionary<string, SigningCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static SigningCase Get(string id) => All.Value[id];

    /// <summary>A few files for the tamper tests: one PE32 and one PE32+ fixture, plus System32 files when available.</summary>
    internal static IEnumerable<(string Name, string Extension, byte[] Data)> TamperInputs()
    {
        yield return ("fixture/dll (PE32)", ".dll", Fixture("dll"));
        yield return ("fixture/exe (PE32+)", ".exe", Fixture("exe"));

        foreach (string path in CorpusFiles().Where(x => x.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).Take(3))
            yield return ($"system32/{Path.GetFileName(path)}", Path.GetExtension(path), File.ReadAllBytes(path));
    }

    private static IEnumerable<SigningCase> Build()
    {
        // 1) Every repository fixture with every key and digest
        foreach (string path in Directory.GetFiles(Path.Combine(Workspace.FilesDir, "Unsigned", "WinPe"), "*_unsigned.dat").Order(StringComparer.Ordinal))
        {
            string name = Path.GetFileName(path);
            string ext = "." + name[..name.IndexOf('_', StringComparison.Ordinal)];

            foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
                yield return new SigningCase($"fixture/{ext[1..]}/{key}-{hash.Name}", ext, () => File.ReadAllBytes(path), key, hash);
        }

        // 2) Edge cases built from a PE32 and a PE32+ fixture
        foreach (string kind in (string[])["dll", "exe"])
        {
            string ext = "." + kind;
            string prefix = $"variant/{kind}";

            foreach (int size in (int[])[1, 7, 8, 513])
                yield return Rsa($"{prefix}/overlay-{size}", ext, () => [.. Fixture(kind), .. Enumerable.Repeat((byte)0xCC, size)]);

            yield return Rsa($"{prefix}/checksum-garbage", ext, () => WithChecksum(Fixture(kind), 0xDEADBEEF));
            yield return Rsa($"{prefix}/checksum-zero", ext, () => WithChecksum(Fixture(kind), 0));
            yield return Rsa($"{prefix}/resign-over-windows-signature", ext, () => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384));
            yield return Rsa($"{prefix}/resign-over-fastcodesign-signature", ext, () => Signers.SignWithFastCodeSign(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384));
            yield return Rsa($"{prefix}/resign-over-nested-windows-signature", ext, () => Signers.SignWithWindows(Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA1, append: true));
            yield return Rsa($"{prefix}/resign-over-overlay-and-signature", ext, () => Signers.SignWithWindows([.. Fixture(kind), .. Enumerable.Repeat((byte)0xCC, 7)], ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA256));

            // Appending a nested signature, as signtool /as does
            byte[] WindowsSigned(KeyKind key, HashAlgorithmName hash, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(key), hash, timestampHash);
            yield return new SigningCase($"{prefix}/append/over-windows-signature", ext, () => WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/over-fastcodesign-signature", ext, () => Signers.SignWithFastCodeSign(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/sha256-over-sha1", ext, () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA1), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/ecdsa-over-rsa", ext, () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256), KeyKind.EcdsaP256, HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/twice", ext, () => Signers.SignWithWindows(WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA1, append: true), KeyKind.Rsa4096, HashAlgorithmName.SHA512, Append: true);
            yield return new SigningCase($"{prefix}/append/timestamped", ext, () => WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/over-timestamped-signature", ext, () => WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, Append: true);
            yield return new SigningCase($"{prefix}/append/unsigned", ext, () => Fixture(kind), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);

            // Page hashes, as signtool /ph writes them
            foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
                yield return new SigningCase($"{prefix}/page-hashes/{key}-{hash.Name}", ext, () => Fixture(kind), key, hash, PageHashes: true);

            foreach (int size in (int[])[1, 4096, 5000])
                yield return new SigningCase($"{prefix}/page-hashes/overlay-{size}", ext, () => [.. Fixture(kind), .. Enumerable.Repeat((byte)0xCC, size)], KeyKind.Rsa2048, HashAlgorithmName.SHA256, PageHashes: true);

            yield return new SigningCase($"{prefix}/page-hashes/append", ext, () => WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true, PageHashes: true);
            yield return new SigningCase($"{prefix}/page-hashes/resign-over-page-hashes", ext, () => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA1, pageHashes: true), KeyKind.Rsa2048, HashAlgorithmName.SHA256, PageHashes: true);
            yield return new SigningCase($"{prefix}/page-hashes/timestamped", ext, () => Fixture(kind), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, PageHashes: true);

            // A description and URL in SpcSpOpusInfo, as signtool /d and /du write them
            foreach ((string name, string? description, string? url) in ((string, string?, string?)[])[("both", "FastCodeSign test program", "https://example.com/info"), ("description-only", "FastCodeSign test program", null), ("url-only", null, "https://example.com/info"), ("empty", "", ""), ("non-ascii-description", "Grüße ✓ 日本語", "http://example.com/"), ("long", new string('d', 1000), "https://example.com/" + new string('u', 1000))])
                yield return new SigningCase($"{prefix}/description/{name}", ext, () => Fixture(kind), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: description, DescriptionUrl: url == null ? null : new Uri(url, UriKind.RelativeOrAbsolute));

            foreach (string url in (string[])["http://a.com/x", "http://a.com/xy", "http://a.com/xyz", "x"])
                yield return new SigningCase($"{prefix}/description/url-length-{url.Length}", ext, () => Fixture(kind), KeyKind.Rsa2048, HashAlgorithmName.SHA256, DescriptionUrl: new Uri(url, UriKind.RelativeOrAbsolute));

            yield return new SigningCase($"{prefix}/description/non-ascii-url", ext, () => Fixture(kind), KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(ArgumentException), true, Description: "Program", DescriptionUrl: new Uri("https://example.com/grüße"));
            yield return new SigningCase($"{prefix}/description/append", ext, () => WindowsSigned(KeyKind.Rsa3072, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true, Description: "Nested", DescriptionUrl: new Uri("https://example.com/nested"));

            // Timestamping a signed file, as signtool timestamp /tr /td /tp does (SignerTimeStampEx3): the timestamp replaces the one the signature has
            byte[] Nested(int count)
            {
                byte[] data = WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256);
                for (int i = 0; i < count; i++)
                    data = Signers.SignWithWindows(data, ext, SigningKeys.Get(i == 0 ? KeyKind.Rsa3072 : KeyKind.EcdsaP256), i == 0 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256, append: true);
                return data;
            }

            SigningCase Timestamp(string name, Func<byte[]> input, int index = 0, HashAlgorithmName? timestampHash = null, KeyKind key = KeyKind.Rsa2048, Type? refuses = null)
                => new SigningCase($"{prefix}/timestamp-signed/{name}", ext, input, key, HashAlgorithmName.SHA256, refuses, refuses != null, timestampHash ?? HashAlgorithmName.SHA256, TimestampIndex: index);

            foreach (HashAlgorithmName timestampHash in (HashAlgorithmName[])[HashAlgorithmName.SHA1, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512])
                yield return Timestamp($"windows-signature-ts-{timestampHash.Name}", () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256), timestampHash: timestampHash);

            yield return Timestamp("fastcodesign-signature", () => Signers.SignWithFastCodeSign(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256));
            yield return Timestamp("ecdsa-signature", () => WindowsSigned(KeyKind.EcdsaP384, HashAlgorithmName.SHA384), key: KeyKind.EcdsaP384);
            yield return Timestamp("replace-rfc3161-timestamp", () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256, HashAlgorithmName.SHA1), timestampHash: HashAlgorithmName.SHA384);
            yield return Timestamp("replace-authenticode-timestamp", () => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, timestampType: TimeStampType.Authenticode));
            yield return Timestamp("nested/primary", () => Nested(1));
            yield return Timestamp("nested/first", () => Nested(1), 1);
            yield return Timestamp("nested/second-of-two", () => Nested(2), 2);
            yield return Timestamp("nested/first-of-two", () => Nested(2), 1);
            yield return Timestamp("nested/retimestamp", () => Signers.TimestampWithWindows(Nested(2), ext, HashAlgorithmName.SHA1, 1), 1);
            yield return Timestamp("nested/third-of-three", () => Signers.SignWithWindows(Nested(2), ext, SigningKeys.Get(KeyKind.Rsa4096), HashAlgorithmName.SHA256, append: true), 3);
            yield return Timestamp("nested/second-of-three", () => Signers.SignWithWindows(Nested(2), ext, SigningKeys.Get(KeyKind.Rsa4096), HashAlgorithmName.SHA256, append: true), 2);
            yield return Timestamp("nested/index-out-of-range", () => Nested(1), 2, refuses: typeof(ArgumentOutOfRangeException));
            yield return Timestamp("unsigned", () => Fixture(kind), refuses: typeof(InvalidOperationException));

            // Removing unsigned attributes and certificates, as signtool remove /u and /c do
            SigningCase Remove(string name, Func<byte[]> input, SignatureParts parts, KeyKind key = KeyKind.Rsa2048, Type? refuses = null)
                => new SigningCase($"{prefix}/remove/{name}", ext, input, key, HashAlgorithmName.SHA256, refuses, refuses != null, RemoveParts: parts);

            byte[] ChainSigned(HashAlgorithmName? timestampHash) => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.RsaChain), HashAlgorithmName.SHA256, timestampHash, SigningKeys.GetAdditionalCertificates(KeyKind.RsaChain));

            yield return Remove("u/timestamp", () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), SignatureParts.UnsignedAttributes);
            yield return Remove("u/authenticode-timestamp", () => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, timestampType: TimeStampType.Authenticode), SignatureParts.UnsignedAttributes);
            yield return Remove("u/nested", () => Signers.SignWithWindows(Nested(2), ext, SigningKeys.Get(KeyKind.Rsa4096), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, append: true), SignatureParts.UnsignedAttributes);
            yield return Remove("u/nothing-to-remove", () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256), SignatureParts.UnsignedAttributes);
            yield return Remove("u/fastcodesign-signature", () => Signers.SignWithFastCodeSign(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), SignatureParts.UnsignedAttributes);
            yield return Remove("c/chain", () => ChainSigned(null), SignatureParts.Certificates, KeyKind.RsaChain);
            yield return Remove("c/nothing-to-remove", () => WindowsSigned(KeyKind.Rsa2048, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), SignatureParts.Certificates);
            yield return Remove("c/nested", () => Signers.SignWithWindows(ChainSigned(null), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, append: true), SignatureParts.Certificates, KeyKind.RsaChain);
            yield return Remove("uc/chain-timestamped", () => ChainSigned(HashAlgorithmName.SHA256), SignatureParts.UnsignedAttributes | SignatureParts.Certificates, KeyKind.RsaChain);
            yield return Remove("uc/ecdsa", () => Signers.SignWithWindows(WindowsSigned(KeyKind.EcdsaP256, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, append: true), SignatureParts.UnsignedAttributes | SignatureParts.Certificates, KeyKind.EcdsaP256);
            yield return Remove("unsigned", () => Fixture(kind), SignatureParts.UnsignedAttributes, refuses: typeof(InvalidOperationException));

            // RFC 3161 timestamps from the local authority, and re-signing over a timestamped signature
            foreach ((KeyKind key, HashAlgorithmName hash, HashAlgorithmName timestampHash) in SigningCase.TimestampMatrix)
                yield return new SigningCase($"{prefix}/timestamp/{key}-{hash.Name}-ts-{timestampHash.Name}", ext, () => Fixture(kind), key, hash, TimestampHash: timestampHash);

            yield return new SigningCase($"{prefix}/timestamp/resign-over-timestamped-windows-signature", ext, () => Signers.SignWithWindows(Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256);

            // Certificates issued by an intermediate CA, or with an unusual serial number, subject or EKU, or expired
            foreach (KeyKind key in SigningKeys.UnusualCertificates)
                yield return new SigningCase($"{prefix}/certificates/{key}", ext, () => Fixture(kind), key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) };

            // An expired certificate with a timestamp from after it expired is still expired
            yield return new SigningCase($"{prefix}/certificates/RsaExpired-ts", ext, () => Fixture(kind), KeyKind.RsaExpired, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256) { BothRefuse = true };
        }

        // 3) Other kinds of PE file: 32-bit executables, a .NET assembly, UEFI applications, other machine types, and optional headers with few data directories
        foreach (string path in Sample(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"), "*.exe", 40))
            yield return Rsa($"kinds/pe32-exe/{Path.GetFileName(path)}", ".exe", () => File.ReadAllBytes(path));

        // Page hashes over many section layouts
        foreach (string path in Sample(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"), "*.exe", 40).Concat(CorpusFiles().Where(x => x.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).Take(10)))
            yield return new SigningCase($"kinds/page-hashes/{Path.GetFileName(path)}", Path.GetExtension(path).ToLowerInvariant(), () => File.ReadAllBytes(path), KeyKind.Rsa2048, HashAlgorithmName.SHA256, PageHashes: true);

        string assembly = Path.Combine(AppContext.BaseDirectory, "Genbox.FastCodeSign.dll");
        if (File.Exists(assembly))
            yield return Rsa("kinds/dotnet/Genbox.FastCodeSign.dll", ".dll", () => File.ReadAllBytes(assembly));

        foreach (string path in Sample(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Boot", "EFI"), "*.efi", 1))
            yield return Rsa($"kinds/efi/{Path.GetFileName(path)}", ".efi", () => File.ReadAllBytes(path));

        yield return Rsa("kinds/machine-arm64", ".exe", () => WithMachine(Fixture("exe"), 0xAA64));
        yield return Rsa("kinds/machine-armnt", ".dll", () => WithMachine(Fixture("dll"), 0x01C4));

        foreach (string kind in (string[])["dll", "exe"])
        {
            // The certificate table is data directory 4, so five is the fewest that can hold it
            yield return Rsa($"kinds/{kind}/data-directories-5", "." + kind, () => WithDataDirectories(Fixture(kind), 5));
            // With four, the certificate table is not a data directory. Windows writes it in the fifth entry anyway, leaves the count at four, and accepts the
            // result; FastCodeSign refuses the file.
            yield return new SigningCase($"kinds/{kind}/data-directories-4", "." + kind, () => WithDataDirectories(Fixture(kind), 4), KeyKind.Rsa2048, HashAlgorithmName.SHA256, FastCodeSignRefuses: typeof(InvalidFileException));
        }

        // 4) Real-world files. Most already carry a Microsoft signature, which both signers replace.
        foreach (string path in CorpusFiles())
            yield return Rsa($"system32/{Path.GetFileName(path)}", Path.GetExtension(path).ToLowerInvariant(), () => File.ReadAllBytes(path));
    }

    private static SigningCase Rsa(string id, string ext, Func<byte[]> input) => new SigningCase(id, ext, input, KeyKind.Rsa2048, HashAlgorithmName.SHA256);

    internal static byte[] Fixture(string kind) => File.ReadAllBytes(Path.Combine(Workspace.FilesDir, "Unsigned", "WinPe", kind + "_unsigned.dat"));

    // The COFF header follows the "PE\0\0" signature at e_lfanew, and Machine is its first field
    private static byte[] WithMachine(byte[] data, ushort machine)
    {
        WriteUInt16LittleEndian(data.AsSpan(ReadInt32LittleEndian(data.AsSpan(0x3C)) + 4), machine);
        return data;
    }

    // NumberOfRvaAndSizes is at offset 92 of a PE32 optional header and 108 of a PE32+ one. The entries after it stay, as padding in the optional header.
    private static byte[] WithDataDirectories(byte[] data, uint count)
    {
        int optionalHeader = ReadInt32LittleEndian(data.AsSpan(0x3C)) + 24;
        bool pe32Plus = ReadUInt16LittleEndian(data.AsSpan(optionalHeader)) == 0x20B;
        WriteUInt32LittleEndian(data.AsSpan(optionalHeader + (pe32Plus ? 108 : 92)), count);
        return data;
    }

    private static byte[] WithChecksum(byte[] data, uint checksum)
    {
        WriteUInt32LittleEndian(data.AsSpan(PeLayout.Read(data).ChecksumOffset), checksum);
        return data;
    }

    /// <summary>
    /// A sample of System32 files up to 2 MiB, so a run covers many linkers and layouts without taking long. A file is picked by a hash of its own name,
    /// so files that Windows Update adds or removes do not change which other files are picked.
    /// </summary>
    private static IEnumerable<string> CorpusFiles()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

        // About 1 in 50 DLLs, 1 in 20 EXEs and 1 in 25 drivers
        return Sample(system32, "*.dll", 50)
              .Concat(Sample(system32, "*.exe", 20))
              .Concat(Sample(Path.Combine(system32, "drivers"), "*.sys", 25));
    }

    private static string[] Sample(string dir, string pattern, uint oneIn)
    {
        if (!Directory.Exists(dir))
            return [];

        return Directory.EnumerateFiles(dir, pattern, SearchOption.TopDirectoryOnly)
                        .Where(x => Picked(Path.GetFileName(x), oneIn) && IsReadablePe(x))
                        .Order(StringComparer.OrdinalIgnoreCase)
                        .ToArray();
    }

    private static bool Picked(string name, uint oneIn) => ReadUInt32LittleEndian(SHA256.HashData(Encoding.UTF8.GetBytes(name.ToUpperInvariant()))) % oneIn == 0;

    private static bool IsReadablePe(string path)
    {
        try
        {
            FileInfo info = new FileInfo(path);
            if (info.Length < 1024 || info.Length > CorpusMaxSize)
                return false;

            using FileStream fs = info.OpenRead();
            Span<byte> mz = stackalloc byte[2];
            return fs.Read(mz) == 2 && mz[0] == 'M' && mz[1] == 'Z';
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
