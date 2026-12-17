using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Catalog inputs, made by the Windows catalog definition API as makecat makes them: version 1 and 2 catalogs, with and without members and attributes.</summary>
[SupportedOSPlatform("windows")]
internal static class CatalogCases
{
    private static readonly Lazy<Dictionary<string, SigningCase>> All = new Lazy<Dictionary<string, SigningCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static SigningCase Get(string id) => All.Value[id];

    /// <summary>Writes a catalog definition file and member files, and lets Windows create the catalog from them.</summary>
    /// <param name="version">1 for SHA-1 member hashes, 2 for SHA-256.</param>
    /// <param name="members">The number of member files.</param>
    /// <param name="attributes">Adds a catalog attribute and a member attribute.</param>
    internal static byte[] Create(int version, int members, bool attributes)
    {
        string cdfPath = Workspace.NewFile(".cdf");
        string dir = Path.GetDirectoryName(cdfPath)!;

        try
        {
            StringBuilder cdf = new StringBuilder();
            cdf.AppendLine("[CatalogHeader]");
            cdf.AppendLine("Name=catalog.cat");
            cdf.AppendLine("ResultDir=" + dir);
            cdf.AppendLine("PublicVersion=0x0000001");
            cdf.AppendLine("EncodingType=0x00010001");

            if (version == 2)
            {
                cdf.AppendLine("CatalogVersion=2");
                cdf.AppendLine("HashAlgorithms=SHA256");
            }

            if (attributes)
                cdf.AppendLine("CATATTR1=0x10010001:OSAttr:2:6.0");

            cdf.AppendLine("[CatalogFiles]");

            for (int i = 0; i < members; i++)
            {
                string member = Path.Combine(dir, $"member{i}.txt");
                File.WriteAllText(member, $"Catalog member {i}\r\n");
                cdf.AppendLine(CultureInfo.InvariantCulture, $"<hash>member{i}.txt={member}");

                if (attributes)
                    cdf.AppendLine(CultureInfo.InvariantCulture, $"<hash>member{i}.txtATTR1=0x10010001:Notes:member {i}");
            }

            File.WriteAllText(cdfPath, cdf.ToString(), Encoding.ASCII);
            CatalogWriter.Create(cdfPath);
            return File.ReadAllBytes(Path.Combine(dir, "catalog.cat"));
        }
        finally
        {
            Workspace.Delete(cdfPath);
        }
    }

    private static IEnumerable<SigningCase> Build()
    {
        foreach (int version in new[] { 1, 2 })
        {
            yield return new SigningCase($"cat/v{version}/empty", ".cat", () => Create(version, 0, false), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
            yield return new SigningCase($"cat/v{version}/members", ".cat", () => Create(version, 3, false), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
            yield return new SigningCase($"cat/v{version}/attributes", ".cat", () => Create(version, 2, true), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        }

        static byte[] Catalog() => Create(2, 2, true);
        static byte[] WindowsSigned(byte[] input, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(input, ".cat", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, timestampHash);
        static byte[] WindowsNested(byte[] input, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(WindowsSigned(input, timestampHash), ".cat", SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, timestampHash, append: true);

        foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
            yield return new SigningCase($"cat/keys/{key}-{hash.Name}", ".cat", Catalog, key, hash);

        foreach (KeyKind key in SigningKeys.UnusualCertificates)
            yield return new SigningCase($"cat/certificates/{key}", ".cat", Catalog, key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) };

        foreach ((KeyKind key, HashAlgorithmName hash, HashAlgorithmName timestampHash) in SigningCase.TimestampMatrix.Where(x => x.Hash != HashAlgorithmName.SHA1))
            yield return new SigningCase($"cat/timestamp/{key}-{hash.Name}-ts-{timestampHash.Name}", ".cat", Catalog, key, hash, TimestampHash: timestampHash);

        yield return new SigningCase("cat/description/both", ".cat", Catalog, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test catalog", DescriptionUrl: new Uri("https://example.com/info"));
        yield return new SigningCase("cat/resign-over-windows-signature", ".cat", () => WindowsSigned(Catalog()), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cat/resign-over-nested-windows-signature", ".cat", () => WindowsNested(Catalog()), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // Nested signatures (signtool /as): Windows signs them as detached id-data over the whole certificate trust list
        yield return new SigningCase("cat/append/over-windows-signature", ".cat", () => WindowsSigned(Catalog()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cat/append/over-windows-signature-ecdsa", ".cat", () => WindowsSigned(Catalog()), KeyKind.EcdsaP256, HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cat/append/over-nested-windows-signature", ".cat", () => WindowsNested(Catalog()), KeyKind.Rsa4096, HashAlgorithmName.SHA512, Append: true);
        yield return new SigningCase("cat/append/timestamp", ".cat", () => WindowsSigned(Catalog()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cat/append/unsigned", ".cat", Catalog, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);

        // Timestamping a signed catalog (SignerTimeStampEx3), the primary signature and a nested one
        yield return new SigningCase("cat/timestamp-signed/primary", ".cat", () => WindowsSigned(Catalog()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
        yield return new SigningCase("cat/timestamp-signed/nested", ".cat", () => WindowsNested(Catalog()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA384, TimestampIndex: 1);
        yield return new SigningCase("cat/timestamp-signed/replace-timestamp", ".cat", () => WindowsSigned(Catalog(), HashAlgorithmName.SHA1), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA512, TimestampIndex: 0);
        yield return new SigningCase("cat/timestamp-signed/index-out-of-range", ".cat", () => WindowsSigned(Catalog()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, typeof(ArgumentOutOfRangeException), true, HashAlgorithmName.SHA256, TimestampIndex: 1);
        yield return new SigningCase("cat/timestamp-signed/unsigned", ".cat", Catalog, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, HashAlgorithmName.SHA256, TimestampIndex: 0);

        // Removing unsigned attributes and certificates, as signtool remove /u and /c do
        yield return new SigningCase("cat/remove/u/timestamp", ".cat", () => WindowsSigned(Catalog(), HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("cat/remove/u/nested", ".cat", () => WindowsNested(Catalog(), HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("cat/remove/uc/chain", ".cat", () => Signers.SignWithWindows(Catalog(), ".cat", SigningKeys.Get(KeyKind.RsaChain), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, SigningKeys.GetAdditionalCertificates(KeyKind.RsaChain)), KeyKind.RsaChain, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes | SignatureParts.Certificates);
        yield return new SigningCase("cat/remove/unsigned", ".cat", Catalog, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, RemoveParts: SignatureParts.UnsignedAttributes);
    }
}
