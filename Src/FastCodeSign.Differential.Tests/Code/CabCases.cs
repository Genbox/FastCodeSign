using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.Enums;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Cabinet inputs, made by makecab: every compression type, reserved areas, several folders and the cabinets of a spanned set.</summary>
[SupportedOSPlatform("windows")]
internal static class CabCases
{
    private static readonly Lazy<Dictionary<string, SigningCase>> All = new Lazy<Dictionary<string, SigningCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static SigningCase Get(string id) => All.Value[id];

    /// <summary>The offset and size of the signature, from the Authenticode record in the per-cabinet reserved area.</summary>
    internal static (int Offset, int Size) GetSignature(byte[] cab) => ((int)BitConverter.ToUInt32(cab, 44), (int)BitConverter.ToUInt32(cab, 48));

    /// <summary>Runs makecab with the directives and member files, and returns cabinet <paramref name="index" /> (from 1) of the set.</summary>
    /// <param name="directives">makecab .Set directives, without the cabinet name and directory.</param>
    /// <param name="files">The member files, by name. A null entry starts a new folder.</param>
    /// <param name="index">The cabinet of a spanned set to return.</param>
    internal static byte[] Create(string[] directives, (string Name, string Content)?[] files, int index = 1)
    {
        string ddf = Workspace.NewFile(".ddf");
        string dir = Path.GetDirectoryName(ddf)!;

        try
        {
            StringBuilder text = new StringBuilder();
            text.AppendLine(".Set CabinetNameTemplate=cab*.cab");
            text.AppendLine(".Set DiskDirectoryTemplate=" + dir);
            text.AppendLine(".Set InfFileName=" + Path.Combine(dir, "setup.inf"));
            text.AppendLine(".Set RptFileName=" + Path.Combine(dir, "setup.rpt"));

            foreach (string directive in directives)
                text.AppendLine(directive);

            foreach ((string Name, string Content)? file in files)
            {
                if (file is not (string name, string content))
                {
                    text.AppendLine(".New Folder");
                    continue;
                }

                File.WriteAllText(Path.Combine(dir, name), content);
                text.AppendLine(CultureInfo.InvariantCulture, $"\"{Path.Combine(dir, name)}\"");
            }

            File.WriteAllText(ddf, text.ToString(), Encoding.ASCII);

            using Process process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "makecab.exe"), ["/F", ddf])
            {
                WorkingDirectory = dir,
                RedirectStandardOutput = true,
                UseShellExecute = false
            })!;

            process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            if (process.ExitCode != 0)
                throw new InvalidOperationException($"makecab failed with exit code {process.ExitCode}.");

            return File.ReadAllBytes(Path.Combine(dir, $"cab{index}.cab"));
        }
        finally
        {
            Workspace.Delete(ddf);
        }
    }

    private static readonly (string Name, string Content)?[] TwoFiles = [("a.txt", "First member of the cabinet\r\n"), ("b.txt", "Second member of the cabinet\r\n")];

    private static IEnumerable<SigningCase> Build()
    {
        (string Name, string Content)?[] manyFiles = [.. Enumerable.Range(0, 12).Select(i => ((string, string)?)($"file{i}.txt", new string((char)('a' + i), 100 + (i * 37))))];
        (string Name, string Content)?[] folders = [TwoFiles[0], null, TwoFiles[1], null, ("c.txt", "Third folder\r\n")];
        (string Name, string Content)?[] spanned = [TwoFiles[0], ("big.txt", new string('x', 3000)), TwoFiles[1], ("big2.txt", new string('y', 3000))];
        string[] stored = [".Set Compress=off"];
        string[] span = [".Set Compress=off", ".Set MaxDiskSize=2048", ".Set CabinetFileCountThreshold=0"];

        yield return new SigningCase("cab/stored", ".cab", () => Create(stored, TwoFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/mszip", ".cab", () => Create([".Set CompressionType=MSZIP"], TwoFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/lzx", ".cab", () => Create([".Set CompressionType=LZX", ".Set CompressionMemory=21"], manyFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/many-files", ".cab", () => Create(stored, manyFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/folders", ".cab", () => Create(stored, folders), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // Windows replaces a per-cabinet reserved area, such as the space makecab reserves for a signature, with its 20-byte record
        yield return new SigningCase("cab/reserve-6144", ".cab", () => Create([".Set ReservePerCabinetSize=6144"], TwoFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/reserve-4", ".cab", () => Create([".Set Compress=off", ".Set ReservePerCabinetSize=4"], folders), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // The reserved areas of the folders stay
        yield return new SigningCase("cab/folder-reserve", ".cab", () => Create([".Set Compress=off", ".Set ReservePerFolderSize=8"], folders), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/folder-and-cabinet-reserve", ".cab", () => Create([".Set Compress=off", ".Set ReservePerFolderSize=3", ".Set ReservePerCabinetSize=100"], folders), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // Windows refuses reserved areas in the data blocks ("An attempt was made to load a program with an incorrect format"), and a 20-byte per-cabinet one
        // that holds no signature ("The file needs to be resized. However, there is already a signature present.")
        yield return new SigningCase("cab/data-reserve", ".cab", () => Create([".Set Compress=off", ".Set ReservePerDataBlockSize=4"], TwoFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true);
        yield return new SigningCase("cab/reserve-20", ".cab", () => Create([".Set Compress=off", ".Set ReservePerCabinetSize=20"], TwoFiles), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true);

        // The cabinets of a spanned set carry the names of the cabinets before and after them
        yield return new SigningCase("cab/span/first", ".cab", () => Create(span, spanned, 1), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/span/middle", ".cab", () => Create(span, spanned, 2), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/span/last", ".cab", () => Create(span, spanned, 3), KeyKind.Rsa2048, HashAlgorithmName.SHA1);

        static byte[] Cab() => Create([".Set CompressionType=MSZIP"], TwoFiles);
        static byte[] WindowsSigned(byte[] input, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(input, ".cab", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, timestampHash);
        static byte[] WindowsNested(byte[] input, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(WindowsSigned(input, timestampHash), ".cab", SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, timestampHash, append: true);

        foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
            yield return new SigningCase($"cab/keys/{key}-{hash.Name}", ".cab", Cab, key, hash);

        foreach (KeyKind key in SigningKeys.UnusualCertificates)
            yield return new SigningCase($"cab/certificates/{key}", ".cab", Cab, key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) };

        foreach ((KeyKind key, HashAlgorithmName hash, HashAlgorithmName timestampHash) in SigningCase.TimestampMatrix)
            yield return new SigningCase($"cab/timestamp/{key}-{hash.Name}-ts-{timestampHash.Name}", ".cab", Cab, key, hash, TimestampHash: timestampHash);

        yield return new SigningCase("cab/description/both", ".cab", Cab, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test cabinet", DescriptionUrl: new Uri("https://example.com/info"));
        yield return new SigningCase("cab/resign-over-windows-signature", ".cab", () => WindowsSigned(Cab()), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        yield return new SigningCase("cab/resign-over-nested-windows-signature", ".cab", () => WindowsNested(Cab()), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

        // Nested signatures, as signtool /as adds them
        yield return new SigningCase("cab/append/over-windows-signature", ".cab", () => WindowsSigned(Cab()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cab/append/over-windows-signature-ecdsa", ".cab", () => WindowsSigned(Cab()), KeyKind.EcdsaP256, HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cab/append/over-nested-windows-signature", ".cab", () => WindowsNested(Cab()), KeyKind.Rsa4096, HashAlgorithmName.SHA512, Append: true);
        yield return new SigningCase("cab/append/timestamp", ".cab", () => WindowsSigned(Cab()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, Append: true);
        yield return new SigningCase("cab/append/unsigned", ".cab", Cab, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Append: true);

        // Timestamping a signed cabinet (SignerTimeStampEx3), the primary signature and a nested one
        yield return new SigningCase("cab/timestamp-signed/primary", ".cab", () => WindowsSigned(Cab()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
        yield return new SigningCase("cab/timestamp-signed/nested", ".cab", () => WindowsNested(Cab()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA384, TimestampIndex: 1);
        yield return new SigningCase("cab/timestamp-signed/replace-timestamp", ".cab", () => WindowsSigned(Cab(), HashAlgorithmName.SHA1), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA512, TimestampIndex: 0);
        yield return new SigningCase("cab/timestamp-signed/index-out-of-range", ".cab", () => WindowsSigned(Cab()), KeyKind.Rsa3072, HashAlgorithmName.SHA384, typeof(ArgumentOutOfRangeException), true, HashAlgorithmName.SHA256, TimestampIndex: 1);
        yield return new SigningCase("cab/timestamp-signed/unsigned", ".cab", Cab, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, HashAlgorithmName.SHA256, TimestampIndex: 0);

        // Removing unsigned attributes and certificates, as signtool remove /u and /c do
        yield return new SigningCase("cab/remove/u/timestamp", ".cab", () => WindowsSigned(Cab(), HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("cab/remove/u/nested", ".cab", () => WindowsNested(Cab(), HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("cab/remove/uc/chain", ".cab", () => Signers.SignWithWindows(Cab(), ".cab", SigningKeys.Get(KeyKind.RsaChain), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, SigningKeys.GetAdditionalCertificates(KeyKind.RsaChain)), KeyKind.RsaChain, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes | SignatureParts.Certificates);
        yield return new SigningCase("cab/remove/unsigned", ".cab", Cab, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, RemoveParts: SignatureParts.UnsignedAttributes);
    }
}
