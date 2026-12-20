using System.Runtime.Versioning;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Windows Installer inputs, made by msi.dll: empty databases, tables, small and large streams, and sub-storages.</summary>
[SupportedOSPlatform("windows")]
internal static class MsiCases
{
    private static readonly Lazy<Dictionary<string, SigningCase>> All = new Lazy<Dictionary<string, SigningCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    private static readonly string[] PropertyTable =
    [
        "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'FastCodeSign test')",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')"
    ];

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static SigningCase Get(string id) => All.Value[id];

    /// <summary>Creates a database with msi.dll.</summary>
    /// <param name="queries">SQL statements to run.</param>
    /// <param name="streams">Streams for the _Streams table, by name and size. The data is a pattern of that size.</param>
    /// <param name="storages">The number of sub-storages for the _Storages table, each a small database.</param>
    internal static byte[] Create(string[] queries, (string Name, int Size)[] streams, int storages = 0)
    {
        string path = Workspace.NewFile(".msi");
        string dir = Path.GetDirectoryName(path)!;

        try
        {
            List<(string, string)> streamFiles = [];

            foreach ((string name, int size) in streams)
            {
                string file = Path.Combine(dir, name + ".bin");
                File.WriteAllBytes(file, [.. Enumerable.Range(0, size).Select(i => unchecked((byte)((i * 7) + name.Length)))]);
                streamFiles.Add((name, file));
            }

            List<(string, string)> storageFiles = [];

            for (int i = 0; i < storages; i++)
            {
                string file = Path.Combine(dir, $"sub{i}.msi");
                MsiWriter.Create(file, PropertyTable, [], [], $"Sub-storage {i}");
                storageFiles.Add(($"Sub{i}", file));
            }

            MsiWriter.Create(path, queries, streamFiles, storageFiles, "FastCodeSign test database");
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    private static IEnumerable<SigningCase> Build()
    {
        yield return new SigningCase("msi/empty", ".msi", () => Create([], []), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("msi/property-table", ".msi", () => Create(PropertyTable, []), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("msi/small-streams", ".msi", () => Create(PropertyTable, [("Alpha", 10), ("beta", 100), ("Gamma2", 4095), ("Empty", 0)]), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("msi/large-streams", ".msi", () => Create(PropertyTable, [("Large", 4096), ("Larger", 70000)]), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("msi/many-streams", ".msi", () => Create(PropertyTable, [.. Enumerable.Range(0, 40).Select(i => ($"S{i}x{(char)('a' + (i % 26))}", 50 + (i * 113)))]), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("msi/storages", ".msi", () => Create(PropertyTable, [("Alpha", 10)], 2), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        static byte[] Msi() => Create(PropertyTable, [("Alpha", 300), ("Large", 5000)], 1);
        static byte[] WindowsSigned(byte[] input, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(input, ".msi", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, timestampHash);

        foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
            yield return new SigningCase($"msi/keys/{key}-{hash.Name}", ".msi", Msi, key, hash);

        foreach (KeyKind key in SigningKeys.UnusualCertificates)
            yield return new SigningCase($"msi/certificates/{key}", ".msi", Msi, key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) };

        foreach ((KeyKind key, HashAlgorithmName hash, HashAlgorithmName timestampHash) in SigningCase.TimestampMatrix)
            yield return new SigningCase($"msi/timestamp/{key}-{hash.Name}-ts-{timestampHash.Name}", ".msi", Msi, key, hash, TimestampHash: timestampHash);

        yield return new SigningCase("msi/description/both", ".msi", Msi, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test installer", DescriptionUrl: new Uri("https://example.com/info"));
        yield return new SigningCase("msi/resign-over-windows-signature", ".msi", () => WindowsSigned(Msi()), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // The Windows Installer SIP cannot nest signatures (signtool /as fails with E_NOINTERFACE), even in an unsigned file
        yield return new SigningCase("msi/append/over-windows-signature", ".msi", () => WindowsSigned(Msi()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);
        yield return new SigningCase("msi/append/unsigned", ".msi", Msi, KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);

        // Timestamping a signed installer (SignerTimeStampEx3)
        yield return new SigningCase("msi/timestamp-signed/primary", ".msi", () => WindowsSigned(Msi()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
        yield return new SigningCase("msi/timestamp-signed/replace-timestamp", ".msi", () => WindowsSigned(Msi(), HashAlgorithmName.SHA1), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA512, TimestampIndex: 0);
        yield return new SigningCase("msi/timestamp-signed/index-out-of-range", ".msi", () => WindowsSigned(Msi()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, typeof(ArgumentOutOfRangeException), true, HashAlgorithmName.SHA256, TimestampIndex: 1);
        yield return new SigningCase("msi/timestamp-signed/unsigned", ".msi", Msi, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, HashAlgorithmName.SHA256, TimestampIndex: 0);

        // Removing unsigned attributes and certificates, as signtool remove /u and /c do
        yield return new SigningCase("msi/remove/u/timestamp", ".msi", () => WindowsSigned(Msi(), HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("msi/remove/uc/chain", ".msi", () => Signers.SignWithWindows(Msi(), ".msi", SigningKeys.Get(KeyKind.RsaChain), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, SigningKeys.GetAdditionalCertificates(KeyKind.RsaChain)), KeyKind.RsaChain, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes | SignatureParts.Certificates);
        yield return new SigningCase("msi/remove/unsigned", ".msi", Msi, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, RemoveParts: SignatureParts.UnsignedAttributes);
    }
}