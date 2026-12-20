using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.Enums;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>PowerShell script inputs: every signable extension in every encoding Windows recognizes, with CRLF and LF line endings, with and without a final newline.</summary>
[SupportedOSPlatform("windows")]
internal static class ScriptCases
{
    private const string NonAscii = "Grüße, café, ✓";

    private static readonly Lazy<Dictionary<string, SigningCase>> All = new Lazy<Dictionary<string, SigningCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static readonly Dictionary<string, string[]> Templates = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [".ps1"] = ["param([string]$Name = 'World')", "Write-Output \"Hello $Name\"", "Get-Date | Out-Null"],
        [".psm1"] = ["function Get-Greeting {", "    param([string]$Name)", "    \"Hello $Name\"", "}", "Export-ModuleMember -Function Get-Greeting"],
        [".psd1"] = ["@{", "    ModuleVersion = '1.0.0'", "    GUID = '6f1c4c55-8c1e-4b6c-9d2a-3b1e2f0a9c11'", "    Author = 'FastCodeSign'", "    FunctionsToExport = @('Get-Greeting')", "}"],
        [".ps1xml"] = ["<?xml version=\"1.0\" encoding=\"utf-8\"?>", "<Types>", "  <Type>", "    <Name>System.String</Name>", "    <Members>", "      <ScriptProperty>", "        <Name>Shout</Name>", "        <GetScriptBlock>$this.ToUpper()</GetScriptBlock>", "      </ScriptProperty>", "    </Members>", "  </Type>", "</Types>"],
        [".psc1"] = ["<?xml version=\"1.0\" encoding=\"utf-8\"?>", "<PSConsoleFile ConsoleSchemaVersion=\"1.0\">", "  <PSVersion>5.1</PSVersion>", "  <PSSnapIns />", "</PSConsoleFile>"],
        [".cdxml"] = ["<?xml version=\"1.0\" encoding=\"utf-8\"?>", "<PowerShellMetadata xmlns=\"http://schemas.microsoft.com/cmdlets-over-objects/2009/11\">", "  <Class ClassName=\"root/cimv2/Win32_Service\">", "    <Version>1.0.0.0</Version>", "    <DefaultNoun>DiffService</DefaultNoun>", "    <InstanceCmdlets>", "      <GetCmdletParameters />", "    </InstanceCmdlets>", "  </Class>", "</PowerShellMetadata>"]
    };

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static SigningCase Get(string id) => All.Value[id];

    internal static bool IsXml(string ext) => ext is ".ps1xml" or ".psc1" or ".cdxml";

    /// <summary>Builds the script text. With <paramref name="nonAscii" />, a comment with non-ASCII text goes on the first line of scripts (within the 32 bytes Windows inspects) and after the declaration in XML.</summary>
    internal static string Text(string ext, bool nonAscii, string newline, bool finalNewline)
    {
        List<string> lines = [.. Templates[ext]];

        if (nonAscii)
        {
            if (IsXml(ext))
                lines.Insert(1, $"<!-- {NonAscii} -->");
            else
                lines.Insert(0, $"# {NonAscii}");
        }

        string text = string.Join(newline, lines);
        return finalNewline ? text + newline : text;
    }

    private static IEnumerable<SigningCase> Build()
    {
        (string Name, Func<string, byte[]> Encode, bool NonAscii, bool BothRefuse)[] encodings =
        [
            ("utf8-bom", s => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(s)], false, false),
            ("utf8-bom-nonascii", s => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(s)], true, false),
            ("utf8-nobom-ascii", Encoding.UTF8.GetBytes, false, false),
            ("utf16le-bom", s => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(s)], false, false),
            ("utf16le-bom-nonascii", s => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(s)], true, false),
            ("utf16be-bom", s => [.. Encoding.BigEndianUnicode.GetPreamble(), .. Encoding.BigEndianUnicode.GetBytes(s)], false, true),
            ("utf16be-bom-nonascii", s => [.. Encoding.BigEndianUnicode.GetPreamble(), .. Encoding.BigEndianUnicode.GetBytes(s)], true, true),
            ("utf16le-nobom", Encoding.Unicode.GetBytes, false, false),
            ("utf16be-nobom", Encoding.BigEndianUnicode.GetBytes, false, false)
        ];

        foreach (string ext in Templates.Keys)
        {
            foreach ((string name, Func<string, byte[]> encode, bool nonAscii, bool bothRefuse) in encodings)
            {
                foreach ((string nlName, string newline) in new[] { ("crlf", "\r\n"), ("lf", "\n") })
                {
                    foreach (bool finalNewline in new[] { true, false })
                    {
                        string text = Text(ext, nonAscii, newline, finalNewline);

                        // Windows signs a BOM-less big-endian file as 8-bit text full of NUL characters. FastCodeSign also checks the content to pick a handler,
                        // and finds no manifest or XML root element in such a file.
                        Type? refuses = name == "utf16be-nobom" && (IsXml(ext) || ext == ".psd1") ? typeof(InvalidOperationException) : null;
                        yield return new SigningCase($"{ext[1..]}/{name}/{nlName}{(finalNewline ? "" : "-no-final-newline")}", ext, () => encode(text), KeyKind.Rsa2048, HashAlgorithmName.SHA256, refuses, bothRefuse);
                    }
                }
            }

            // BOM-less UTF-8: Windows picks UTF-8 only when the first 32 bytes hold valid non-ASCII UTF-8, so put it on the first line. XML starts with the ASCII declaration, so it only gets the ANSI case below.
            if (!IsXml(ext))
            {
                string early = Text(ext, true, "\r\n", true);
                yield return new SigningCase($"{ext[1..]}/utf8-nobom-nonascii-first-line/crlf", ext, () => Encoding.UTF8.GetBytes(early), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
            }

            // ANSI text (or late non-ASCII UTF-8) hashes through the system code page on Windows. FastCodeSign refuses it on purpose rather than guess the code page.
            string late = string.Join("\r\n", Templates[ext]) + "\r\n" + (IsXml(ext) ? $"<!-- {NonAscii} -->" : $"# {NonAscii}") + "\r\n";
            yield return new SigningCase($"{ext[1..]}/ansi-nonascii-late/crlf", ext, () => Encoding.Latin1.GetBytes(late.Replace('✓', 'x')), KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidDataException));
            yield return new SigningCase($"{ext[1..]}/utf8-nobom-nonascii-late/crlf", ext, () => Encoding.UTF8.GetBytes(late), KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidDataException));

            // Re-signing over an existing Windows signature
            string resign = Text(ext, false, "\r\n", true);
            yield return new SigningCase($"{ext[1..]}/resign-over-windows-signature", ext, () => Signers.SignWithWindows([.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(resign)], ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
        }

        // Every key and digest, on one script
        string keyText = Text(".ps1", false, "\r\n", true);
        foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
            yield return new SigningCase($"ps1/keys/{key}-{hash.Name}", ".ps1", () => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(keyText)], key, hash);

        foreach (KeyKind key in SigningKeys.UnusualCertificates)
            yield return new SigningCase($"ps1/certificates/{key}", ".ps1", () => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(keyText)], key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) };

        // RFC 3161 timestamps from the local authority, in UTF-8, UTF-16 and XML signature blocks
        foreach ((KeyKind key, HashAlgorithmName hash, HashAlgorithmName timestampHash) in SigningCase.TimestampMatrix)
            yield return new SigningCase($"ps1/timestamp/{key}-{hash.Name}-ts-{timestampHash.Name}", ".ps1", () => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(keyText)], key, hash, TimestampHash: timestampHash);

        yield return new SigningCase("ps1/timestamp/utf16le-bom", ".ps1", () => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(keyText)], KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256);

        string xmlText = Text(".ps1xml", false, "\r\n", true);
        yield return new SigningCase("ps1xml/timestamp/utf8-bom", ".ps1xml", () => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(xmlText)], KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256);

        // The PowerShell SIP cannot nest signatures: Windows refuses signtool /as on a script with E_NOINTERFACE, even an unsigned one
        byte[] KeyScript() => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(keyText)];
        yield return new SigningCase("ps1/append/over-windows-signature", ".ps1", () => Signers.SignWithWindows(KeyScript(), ".ps1", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);
        yield return new SigningCase("ps1xml/append/over-windows-signature", ".ps1xml", () => Signers.SignWithWindows([.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(xmlText)], ".ps1xml", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);
        yield return new SigningCase("ps1/append/unsigned", ".ps1", KeyScript, KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);

        // A description and URL in SpcSpOpusInfo, as signtool /d and /du write them
        yield return new SigningCase("ps1/description/both", ".ps1", KeyScript, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test script", DescriptionUrl: new Uri("https://example.com/info"));
        yield return new SigningCase("ps1/description/non-ascii", ".ps1", () => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(keyText)], KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "Grüße ✓", DescriptionUrl: new Uri("http://example.com/"));
        yield return new SigningCase("ps1xml/description/both", ".ps1xml", () => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(xmlText)], KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test types", DescriptionUrl: new Uri("https://example.com/info"));

        // Timestamping a signed script, as signtool timestamp does (SignerTimeStampEx3), in UTF-8, UTF-16 and XML signature blocks
        static byte[] WindowsSignedScript(string ext, byte[] text, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(text, ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, timestampHash);
        yield return new SigningCase("ps1/timestamp-signed/utf8-bom", ".ps1", () => WindowsSignedScript(".ps1", KeyScript()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
        yield return new SigningCase("ps1/timestamp-signed/utf16le-bom", ".ps1", () => WindowsSignedScript(".ps1", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(keyText)]), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA384, TimestampIndex: 0);
        yield return new SigningCase("ps1/timestamp-signed/replace-timestamp", ".ps1", () => WindowsSignedScript(".ps1", KeyScript(), HashAlgorithmName.SHA1), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA512, TimestampIndex: 0);
        yield return new SigningCase("ps1xml/timestamp-signed/utf8-bom", ".ps1xml", () => WindowsSignedScript(".ps1xml", [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(xmlText)]), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
        yield return new SigningCase("ps1/timestamp-signed/index-out-of-range", ".ps1", () => WindowsSignedScript(".ps1", KeyScript()), KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(ArgumentOutOfRangeException), true, HashAlgorithmName.SHA256, TimestampIndex: 1);
        yield return new SigningCase("ps1/timestamp-signed/unsigned", ".ps1", KeyScript, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, HashAlgorithmName.SHA256, TimestampIndex: 0);

        // Removing unsigned attributes and certificates, as signtool remove /u and /c do
        yield return new SigningCase("ps1/remove/u/timestamp", ".ps1", () => WindowsSignedScript(".ps1", KeyScript(), HashAlgorithmName.SHA256), KeyKind.Rsa2048, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("ps1/remove/u/utf16le-bom", ".ps1", () => WindowsSignedScript(".ps1", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(keyText)], HashAlgorithmName.SHA256), KeyKind.Rsa2048, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("ps1xml/remove/u/timestamp", ".ps1xml", () => WindowsSignedScript(".ps1xml", [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(xmlText)], HashAlgorithmName.SHA256), KeyKind.Rsa2048, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes);
        yield return new SigningCase("ps1/remove/uc/chain", ".ps1", () => Signers.SignWithWindows(KeyScript(), ".ps1", SigningKeys.Get(KeyKind.RsaChain), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, SigningKeys.GetAdditionalCertificates(KeyKind.RsaChain)), KeyKind.RsaChain, HashAlgorithmName.SHA256, RemoveParts: SignatureParts.UnsignedAttributes | SignatureParts.Certificates);
        yield return new SigningCase("ps1/remove/unsigned", ".ps1", KeyScript, KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true, RemoveParts: SignatureParts.UnsignedAttributes);

        yield return new SigningCase("ps1/timestamp/resign-over-timestamped-windows-signature", ".ps1", () => Signers.SignWithWindows([.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(keyText)], ".ps1", SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, HashAlgorithmName.SHA384), KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256);

        foreach (SigningCase wsh in BuildWsh())
            yield return wsh;
    }

    /// <summary>Windows Script Host scripts, which the WSH SIP (wshext.dll) signs: VBScript and JScript, in the encodings Windows recognizes.</summary>
    private static IEnumerable<SigningCase> BuildWsh()
    {
        Dictionary<string, (string[] Lines, string Comment)> templates = new Dictionary<string, (string[] Lines, string Comment)>(StringComparer.Ordinal)
        {
            [".vbs"] = (["Option Explicit", "Dim name", "name = \"World\"", "WScript.Echo \"Hello \" & name"], "' "),
            [".js"] = (["var name = 'World';", "WScript.Echo('Hello ' + name);"], "// ")
        };

        (string Name, Func<string, byte[]> Encode, bool NonAscii, Type? Refuses)[] encodings =
        [
            ("utf8-bom", s => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(s)], false, null),
            ("utf8-bom-nonascii", s => [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(s)], true, null),
            ("ascii", Encoding.ASCII.GetBytes, false, null),
            ("utf16le-bom", s => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(s)], false, null),
            ("utf16le-bom-nonascii", s => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(s)], true, null),
            ("utf16be-bom", s => [.. Encoding.BigEndianUnicode.GetPreamble(), .. Encoding.BigEndianUnicode.GetBytes(s)], false, null),

            // Without a BOM, Windows decodes the file with the system ANSI code page. FastCodeSign refuses non-ASCII text in it rather than guess the code page.
            ("utf8-nobom-nonascii", Encoding.UTF8.GetBytes, true, typeof(InvalidDataException)),
            ("ansi-nonascii", s => Encoding.Latin1.GetBytes(s.Replace('✓', 'x')), true, typeof(InvalidDataException))
        ];

        foreach ((string ext, (string[] lines, string comment)) in templates)
        {
            string TemplateText(bool nonAscii, string newline, bool finalNewline)
            {
                string text = string.Join(newline, nonAscii ? [comment + NonAscii, .. lines] : lines);
                return finalNewline ? text + newline : text;
            }

            foreach ((string name, Func<string, byte[]> encode, bool nonAscii, Type? refuses) in encodings)
            {
                foreach ((string nlName, string newline) in new[] { ("crlf", "\r\n"), ("lf", "\n") })
                {
                    foreach (bool finalNewline in new[] { true, false })
                    {
                        string text = TemplateText(nonAscii, newline, finalNewline);
                        yield return new SigningCase($"{ext[1..]}/{name}/{nlName}{(finalNewline ? "" : "-no-final-newline")}", ext, () => encode(text), KeyKind.Rsa2048, HashAlgorithmName.SHA256, refuses);
                    }
                }
            }

            string plain = TemplateText(false, "\r\n", true);
            byte[] Plain() => Encoding.ASCII.GetBytes(plain);
            static byte[] WindowsSigned(byte[] input, string extension, HashAlgorithmName? timestampHash = null) => Signers.SignWithWindows(input, extension, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, timestampHash);

            foreach ((KeyKind key, HashAlgorithmName hash) in SigningCase.KeyMatrix)
                yield return new SigningCase($"{ext[1..]}/keys/{key}-{hash.Name}", ext, Plain, key, hash);

            yield return new SigningCase($"{ext[1..]}/certificates/{nameof(KeyKind.RsaChain)}", ext, Plain, KeyKind.RsaChain, HashAlgorithmName.SHA256);
            yield return new SigningCase($"{ext[1..]}/timestamp/Rsa2048-SHA256-ts-SHA384", ext, Plain, KeyKind.Rsa2048, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA384);
            yield return new SigningCase($"{ext[1..]}/timestamp/EcdsaP256-SHA256-ts-SHA256", ext, Plain, KeyKind.EcdsaP256, HashAlgorithmName.SHA256, TimestampHash: HashAlgorithmName.SHA256);
            yield return new SigningCase($"{ext[1..]}/description/both", ext, Plain, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: "FastCodeSign test script", DescriptionUrl: new Uri("https://example.com/info"));
            yield return new SigningCase($"{ext[1..]}/resign-over-windows-signature", ext, () => WindowsSigned(Plain(), ext), KeyKind.Rsa2048, HashAlgorithmName.SHA256);
            yield return new SigningCase($"{ext[1..]}/resign-over-windows-signature-utf16le", ext, () => WindowsSigned([.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(plain)], ext), KeyKind.Rsa2048, HashAlgorithmName.SHA256);

            // The WSH SIP cannot nest signatures: Windows refuses signtool /as with E_NOINTERFACE
            yield return new SigningCase($"{ext[1..]}/append/over-windows-signature", ext, () => WindowsSigned(Plain(), ext), KeyKind.Rsa2048, HashAlgorithmName.SHA256, BothRefuse: true, Append: true);
            yield return new SigningCase($"{ext[1..]}/timestamp-signed/primary", ext, () => WindowsSigned(Plain(), ext), KeyKind.Rsa3072, HashAlgorithmName.SHA384, TimestampHash: HashAlgorithmName.SHA256, TimestampIndex: 0);
            yield return new SigningCase($"{ext[1..]}/remove/u/timestamp", ext, () => WindowsSigned(Plain(), ext, HashAlgorithmName.SHA256), KeyKind.Rsa3072, HashAlgorithmName.SHA384, RemoveParts: SignatureParts.UnsignedAttributes);

            // Windows refuses an empty script ("The parameter is incorrect"), and FastCodeSign has no handler for it
            yield return new SigningCase($"{ext[1..]}/empty", ext, () => [], KeyKind.Rsa2048, HashAlgorithmName.SHA256, typeof(InvalidOperationException), true);

            // The description changes the CMS length 2 bytes at a time, so the last Base64 line takes every length, including those Windows appends to the line before it
            for (int length = 1; length <= 24; length++)
                yield return new SigningCase($"{ext[1..]}/description/length-{length}", ext, Plain, KeyKind.Rsa2048, HashAlgorithmName.SHA256, Description: new string('d', length));
        }
    }
}