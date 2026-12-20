using System.Formats.Asn1;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Signs one case with both signers, compares the outputs and checks that each side verifies the other's signature.</summary>
[SupportedOSPlatform("windows")]
internal static class DifferentialRunner
{
    /// <summary>Runs the case and fails the test on any difference.</summary>
    internal static void Run(SigningCase tc, FileFormat format)
    {
        X509Certificate2 certificate = SigningKeys.Get(tc.Key);
        byte[] input = tc.Input();

        byte[]? windows = null;
        byte[]? ours = null;
        Exception? windowsError = null;
        Exception? oursError = null;

        try
        {
            if (tc.RemoveParts is SignatureParts windowsParts)
                windows = Signers.RemovePartsWithWindows(input, tc.Extension, windowsParts);
            else
            {
                windows = tc.TimestampIndex is int windowsIndex
                    ? Signers.TimestampWithWindows(input, tc.Extension, tc.TimestampHash!.Value, windowsIndex)
                    : Signers.SignWithWindows(input, tc.Extension, certificate, tc.Hash, tc.TimestampHash, SigningKeys.GetAdditionalCertificates(tc.Key), append: tc.Append, description: tc.Description, descriptionUrl: tc.DescriptionUrl, pageHashes: tc.PageHashes);
            }
        }
        catch (InvalidOperationException ex)
        {
            windowsError = ex;
        }

        try
        {
            if (tc.RemoveParts is SignatureParts oursParts)
                ours = CodeSign.RemoveSignatureParts(input.ToArray(), oursParts, "file" + tc.Extension).ToArray();
            else
            {
                ours = tc.TimestampIndex is int oursIndex
                    ? Signers.TimestampWithFastCodeSign(input, tc.Extension, tc.TimestampHash!.Value, oursIndex)
                    : Signers.SignWithFastCodeSign(input, tc.Extension, certificate, tc.Hash, tc.TimestampHash, SigningKeys.GetAdditionalCertificates(tc.Key), tc.Append, tc.Description, tc.DescriptionUrl, tc.PageHashes);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            oursError = ex;
        }

        List<string> failures = [];

        if (tc.FastCodeSignRefuses != null && !tc.BothRefuse)
        {
            if (oursError?.GetType() != tc.FastCodeSignRefuses)
                failures.Add($"FastCodeSign was expected to refuse this input with {tc.FastCodeSignRefuses.Name}, but {(oursError == null ? "it signed it" : "threw " + oursError.GetType().Name + ": " + oursError.Message)}.");

            if (windowsError != null)
                failures.Add($"The case expects Windows to sign this input, but it refused: {windowsError.Message}");
        }
        else if (tc.BothRefuse)
        {
            if (windowsError == null)
                failures.Add("The case expects Windows to refuse this input, but it signed it.");

            // An expired certificate is not a fault of the input, nor is a format that cannot hold a nested signature
            Type refusal = typeof(InvalidDataException);
            if (tc.FastCodeSignRefuses != null)
                refusal = tc.FastCodeSignRefuses;
            else if (SigningKeys.IsExpired(tc.Key))
                refusal = typeof(InvalidOperationException);
            else if (tc.Append)
                refusal = typeof(NotSupportedException);

            if (oursError?.GetType() != refusal)
                failures.Add($"FastCodeSign was expected to refuse this input with {refusal.Name}, but {(oursError == null ? "it signed it" : "threw " + oursError.GetType().Name + ": " + oursError.Message)}.");
        }
        else if (windowsError != null && oursError != null)
            failures.Add($"Both signers refused the input, so nothing was compared. Windows: {windowsError.Message} FastCodeSign threw {oursError.GetType().Name}: {oursError.Message}");
        else if (windowsError != null)
            failures.Add($"Windows refused to sign, but FastCodeSign signed it. Windows: {windowsError.Message}");
        else if (oursError != null)
            failures.Add($"FastCodeSign refused to sign, but Windows signed it. FastCodeSign threw {oursError.GetType().Name}: {oursError.Message}");
        else
        {
            try
            {
                CompareOutputs(input, windows!, ours!, tc, format, failures);
            }
            catch (Exception ex) when (ex is InvalidDataException or AsnContentException or ArgumentException)
            {
                failures.Add($"The outputs could not be compared: {ex.GetType().Name}: {ex.Message}");
            }

            CrossVerify(windows!, ours!, tc, certificate, failures);
        }

        if (failures.Count == 0)
            return;

        string artifacts = Workspace.SaveArtifacts(tc.Id, tc.Extension, ("input", input), ("windows", windows), ("fastcodesign", ours));
        Assert.Fail($"{tc.Id}:{Environment.NewLine}- {string.Join(Environment.NewLine + "- ", failures)}{Environment.NewLine}Files: {artifacts}");
    }

    private static void CompareOutputs(byte[] input, byte[] windows, byte[] ours, SigningCase tc, FileFormat format, List<string> failures)
    {
        bool deterministic = SigningKeys.IsDeterministic(tc.Key);

        if (deterministic && windows.AsSpan().SequenceEqual(ours))
            return;

        // Windows and FastCodeSign lay out compound files differently, so installer files are compared by their entries
        if (format == FileFormat.Msi)
        {
            CompareMsi(input, windows, ours, tc, deterministic, failures);
            return;
        }

        // Editing a signature signs nothing, and the timestamp authority answers equal requests with equal tokens, so the files must be identical
        if (tc.IsEdit)
        {
            if (windows.AsSpan().SequenceEqual(ours))
                return;

            int offset = windows.AsSpan().CommonPrefixLength(ours);
            failures.Add($"The edited files differ at 0x{offset:X} (lengths: Windows {windows.Length}, FastCodeSign {ours.Length}){(format == FileFormat.Pe ? ", in " + PeLayout.Read(windows).Describe(offset) : "")}.");
            return;
        }

        byte[] windowsCms;
        byte[] oursCms;

        if (format == FileFormat.Pe)
        {
            PeLayout wl = PeLayout.Read(windows);
            PeLayout ol = PeLayout.Read(ours);
            windowsCms = wl.GetFirstCms(windows);
            oursCms = ol.GetFirstCms(ours);

            // The CheckSum and the table size follow from the CMS, so they are only comparable when the CMS is identical
            byte[] w = windows[..(int)wl.CertTableOffset];
            byte[] o = ours[..(int)ol.CertTableOffset];

            if (!windowsCms.AsSpan().SequenceEqual(oursCms))
            {
                Blank(w, wl.ChecksumOffset, 4);
                Blank(o, ol.ChecksumOffset, 4);
                Blank(w, wl.SecurityDirectoryOffset + 4, 4);
                Blank(o, ol.SecurityDirectoryOffset + 4, 4);
            }

            if (!w.AsSpan().SequenceEqual(o))
            {
                int offset = w.AsSpan().CommonPrefixLength(o);
                failures.Add($"The file differs before the certificate table at 0x{offset:X}, in {wl.Describe(offset)}.");
            }

            ComparePeCertificateTable(windows, wl, windowsCms.Length, ours, ol, oursCms.Length, failures);
        }
        else if (format == FileFormat.Cab)
        {
            // The cabinet data up to the signature must be identical, and the signature is padded to eight bytes with zeros
            (int windowsOffset, int windowsSize) = CabCases.GetSignature(windows);
            (int oursOffset, int oursSize) = CabCases.GetSignature(ours);
            windowsCms = windows.AsSpan(windowsOffset, windowsSize).ToArray();
            oursCms = ours.AsSpan(oursOffset, oursSize).ToArray();
            windowsCms = windowsCms[..Asn1Length(windowsCms)];
            oursCms = oursCms[..Asn1Length(oursCms)];

            byte[] w = windows[..windowsOffset];
            byte[] o = ours[..oursOffset];

            if (!windowsCms.AsSpan().SequenceEqual(oursCms))
            {
                Blank(w, 48, 4);
                Blank(o, 48, 4);
            }

            if (!w.AsSpan().SequenceEqual(o))
                failures.Add($"The cabinet differs before the signature at 0x{w.AsSpan().CommonPrefixLength(o):X}.");

            if (oursOffset + oursSize != ours.Length || oursSize - oursCms.Length != (8 - (oursCms.Length % 8)) % 8 || ours.AsSpan(oursOffset + oursCms.Length).ContainsAnyExcept((byte)0))
                failures.Add($"FastCodeSign pads the signature differently: {oursSize} bytes for a {oursCms.Length}-byte CMS, in a {ours.Length}-byte file.");

            if (windowsSize - windowsCms.Length != (8 - (windowsCms.Length % 8)) % 8)
                failures.Add($"Windows pads the signature unexpectedly: {windowsSize} bytes for a {windowsCms.Length}-byte CMS.");
        }
        else if (format == FileFormat.Catalog)
        {
            // The whole catalog is the CMS
            windowsCms = windows;
            oursCms = ours;
        }
        else
        {
            int windowsStart = FindSignatureBlock(windows, tc.Extension);
            int oursStart = FindSignatureBlock(ours, tc.Extension);

            if (!windows.AsSpan(0, windowsStart).SequenceEqual(ours.AsSpan(0, oursStart)))
                failures.Add($"The script text before the signature block differs. First difference at 0x{windows.AsSpan(0, windowsStart).CommonPrefixLength(ours.AsSpan(0, oursStart)):X}.");

            CompareBlockLayout(windows, windowsStart, ours, oursStart, failures);
            windowsCms = ExtractScriptCms(windows, tc.Extension);
            oursCms = ExtractScriptCms(ours, tc.Extension);
        }

        // Appending to a signed input nests the new signature in the existing one; appending to an unsigned input signs it as usual
        bool appended = tc.Append && CodeSignProvider.FromData(input.ToArray(), null, "file" + tc.Extension).HasSignature();
        foreach (string diff in CmsComparer.Compare(windowsCms, oursCms, SigningKeys.Get(tc.Key), deterministic, tc.TimestampHash, appended))
            failures.Add("CMS " + diff);
    }

    /// <summary>The WIN_CERTIFICATE header and the zero padding after the CMS must follow the same rules as Windows.</summary>
    private static void ComparePeCertificateTable(byte[] windows, PeLayout wl, int windowsCms, byte[] ours, PeLayout ol, int oursCms, List<string> failures)
    {
        static (uint Length, uint RevisionType, uint PadInEntry, uint PadAfterEntry, bool ZeroPadding) Read(byte[] data, PeLayout layout, int cmsLength)
        {
            ReadOnlySpan<byte> table = data.AsSpan((int)layout.CertTableOffset, (int)layout.CertTableSize);
            uint length = ReadUInt32LittleEndian(table);
            bool zero = !table[(8 + cmsLength)..].ContainsAnyExcept((byte)0);
            return (length, ReadUInt32LittleEndian(table[4..]), length - 8 - (uint)cmsLength, layout.CertTableSize - length, zero);
        }

        (uint Length, uint RevisionType, uint PadInEntry, uint PadAfterEntry, bool ZeroPadding) w = Read(windows, wl, windowsCms);
        (uint Length, uint RevisionType, uint PadInEntry, uint PadAfterEntry, bool ZeroPadding) o = Read(ours, ol, oursCms);

        if (w.RevisionType != o.RevisionType)
            failures.Add($"WIN_CERTIFICATE revision/type: Windows 0x{w.RevisionType:X8}, FastCodeSign 0x{o.RevisionType:X8}.");

        if (w.PadAfterEntry != o.PadAfterEntry || w.Length % 8 == 0 != (o.Length % 8 == 0))
            failures.Add($"Certificate table padding: Windows puts {w.PadInEntry} bytes in the entry and {w.PadAfterEntry} after it, FastCodeSign {o.PadInEntry} and {o.PadAfterEntry}.");

        if (!o.ZeroPadding)
            failures.Add("FastCodeSign's certificate table padding is not zero.");

        if (ol.CertTableOffset + ol.CertTableSize != ours.Length)
            failures.Add("FastCodeSign's certificate table does not end at the end of the file.");
    }

    /// <summary>
    /// The marker lines, the comment decoration of every line and the wrapping must match Windows. The CMS lengths can differ, as ECDSA signatures and timestamp tokens vary in length,
    /// so runs of identical full-length lines are collapsed into one, and the last Base64 line, whose length follows from the CMS length, is described without it.
    /// </summary>
    private static void CompareBlockLayout(byte[] windows, int windowsStart, byte[] ours, int oursStart, List<string> failures)
    {
        static List<string> Shape(byte[] data, int start)
        {
            Encoding encoding = DetectEncoding(data);
            string[] lines = encoding.GetString(data)[encoding.GetString(data.AsSpan(0, start)).Length..].Split('\n');

            List<string> shape = [];

            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                string described;

                if (line.Contains("signature block", StringComparison.Ordinal) || line.Length == 0)
                    described = line.Replace("\r", "\\r", StringComparison.Ordinal);
                else
                {
                    // The comment decoration around the Base64: "# " for PowerShell scripts, "<!-- " and " -->" for XML, and "'' SIG '' " and "// SIG // " for WSH
                    int first = CommentPrefix(line).Length;
                    int last = line.TrimEnd('\r').TrimEnd(" ->".ToCharArray()).Length;
                    bool lastBase64Line = i + 1 < lines.Length && lines[i + 1].Contains("End signature block", StringComparison.Ordinal);
                    string length = lastBase64Line ? "the rest" : (last - first).ToString(CultureInfo.InvariantCulture);
                    described = $"'{line[..first]}' + {length} Base64 chars + '{line[last..].Replace("\r", "\\r", StringComparison.Ordinal)}'";
                }

                if (shape.Count == 0 || shape[^1] != described)
                    shape.Add(described);
            }

            return shape;
        }

        List<string> w = Shape(windows, windowsStart);
        List<string> o = Shape(ours, oursStart);

        if (!w.SequenceEqual(o, StringComparer.Ordinal))
            failures.Add($"The signature block layout differs. Windows: [{string.Join(" | ", w)}], FastCodeSign: [{string.Join(" | ", o)}]");
    }

    private static void CrossVerify(byte[] windows, byte[] ours, SigningCase tc, X509Certificate2 certificate, List<string> failures)
    {
        // A certificate that is not valid for code signing, or has expired, leaves the signature intact but untrusted
        // (WinVerifyTrust reports the untrusted test root before a wrong EKU, so only FastCodeSign shows the wrong usage)
        WinVerifyTrustResult? expectedWindows = null;
        if (SigningKeys.IsExpired(tc.Key))
            expectedWindows = WinVerifyTrustResult.CERT_E_EXPIRED;

        // Removing the certificates other than the signer's takes away the intermediates, so the chain cannot be built, though with a
        // nested signature WinVerifyTrust still reports the untrusted test root
        bool chainRemoved = tc.RemoveParts is SignatureParts parts && (parts & SignatureParts.Certificates) != SignatureParts.None && SigningKeys.GetIntermediates(tc.Key).Length > 0;
        if (chainRemoved && !tc.Id.Contains("/nested", StringComparison.Ordinal))
            expectedWindows = WinVerifyTrustResult.CERT_E_CHAINING;

        CertificateTrustStatus expectedTrust = expectedWindows == null && !chainRemoved && !SigningKeys.IsWrongUsage(tc.Key) ? CertificateTrustStatus.Trusted : CertificateTrustStatus.Untrusted;

        // WinVerifyTrust reports a catalog with a nested signature as unsigned, also one that Windows signed itself, though every signature in it is valid
        if (tc.Extension == ".cat" && HasNestedSignature(windows))
            expectedWindows = WinVerifyTrustResult.TRUST_E_NOSIGNATURE;

        CheckWindows(ours, "the FastCodeSign signature", expectedWindows);

        // WinVerifyTrust rejects an installer file that ends with the first sector of a chain, as it does not count that sector when it checks for data after
        // the end, also one that Windows signed itself. FastCodeSign lays out its files so they do not end that way.
        CheckWindows(windows, "its own signature", tc.Extension == ".msi" && expectedWindows == null && MsiEndsWithChainStart(windows) ? WinVerifyTrustResult.TRUST_E_BAD_DIGEST : expectedWindows);

        // An appended signature is nested in an existing one by another key, whose root must be trusted too, and only the appended signature is timestamped
        X509Certificate2[] otherRoots = tc.Append || tc.IsEdit ? [.. SigningCase.KeyMatrix.Select(x => SigningKeys.GetRoot(x.Key)).Distinct()] : [];

        try
        {
            CodeSignVerificationResult verification = Signers.VerifyWithFastCodeSign(windows, tc.Extension, certificate, otherRoots);

            if (verification.IntegrityStatus != SignatureIntegrityStatus.Valid || verification.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify the Windows signature as expected (integrity Valid, trust {expectedTrust}): integrity {verification.IntegrityStatus}, trust {verification.TrustStatus}. {verification.Diagnostic} {Chains(verification)}");

            if (tc.TimestampHash != null && !HasTrustedTimestamp(verification))
                failures.Add($"FastCodeSign does not verify the Windows timestamp: {string.Join(", ", verification.Signers.Select(x => x.TimestampStatus))}.");

            CodeSignVerificationResult own = Signers.VerifyWithFastCodeSign(ours, tc.Extension, certificate, otherRoots);

            if (own.IntegrityStatus != SignatureIntegrityStatus.Valid || own.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify its own signature as expected (integrity Valid, trust {expectedTrust}): integrity {own.IntegrityStatus}, trust {own.TrustStatus}. {own.Diagnostic} {Chains(own)}");

            if (tc.TimestampHash != null && !HasTrustedTimestamp(own))
                failures.Add($"FastCodeSign does not verify its own timestamp: {string.Join(", ", own.Signers.Select(x => x.TimestampStatus))}.");
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            failures.Add($"FastCodeSign throws when verifying: {ex.GetType().Name}: {ex.Message}");
        }

        void CheckWindows(byte[] data, string what, WinVerifyTrustResult? expectedResult)
        {
            bool accepted = Signers.WindowsAcceptsIntegrity(data, tc.Extension, out WinVerifyTrustResult result);

            if (expectedResult is WinVerifyTrustResult expected ? result != expected : !accepted)
                failures.Add($"WinVerifyTrust returns {result} for {what}; expected {expectedResult?.ToString() ?? "SUCCESS or CERT_E_UNTRUSTEDROOT"}.");
        }

        bool HasTrustedTimestamp(CodeSignVerificationResult result)
        {
            if (tc.TimestampIndex is int index)
                return index == 0 ? result.Signers is [{ TimestampStatus: TimestampVerificationStatus.Trusted }, ..] : result.Signers.Skip(1).Any(static x => x.TimestampStatus == TimestampVerificationStatus.Trusted);

            return tc.Append ? result.Signers is [.., { TimestampStatus: TimestampVerificationStatus.Trusted }] : result.Signers is [{ TimestampStatus: TimestampVerificationStatus.Trusted }];
        }

        static string Chains(CodeSignVerificationResult result) => string.Join("; ", result.Signers.Select(x => $"[{string.Join(", ", x.ChainStatuses.Select(s => s.Status))}]"));
    }

    /// <summary>Whether the last sector of a compound file is no sector's successor in the FAT, so it starts a chain or is free.</summary>
    private static bool MsiEndsWithChainStart(byte[] data)
    {
        int sectorSize = 1 << ReadUInt16LittleEndian(data.AsSpan(0x1E));
        int headerSpace = Math.Max(512, sectorSize);
        uint last = (uint)(((data.Length - headerSpace) / sectorSize) - 1);
        int fatSectors = (int)Math.Min(109, ReadUInt32LittleEndian(data.AsSpan(0x2C)));

        bool successor = false;
        uint lastEntry = 0;

        for (int i = 0; i < fatSectors; i++)
        {
            int offset = headerSpace + ((int)ReadUInt32LittleEndian(data.AsSpan(0x4C + (i * 4))) * sectorSize);

            for (int j = 0; j < sectorSize; j += 4)
            {
                uint entry = ReadUInt32LittleEndian(data.AsSpan(offset + j));
                successor |= entry == last;

                if ((i * (sectorSize / 4)) + (j / 4) == last)
                    lastEntry = entry;
            }
        }

        // FAT and DIFAT sectors are not chained through the FAT, and Windows accepts a file that ends with one
        return !successor && lastEntry is not (0xFFFF_FFFD or 0xFFFF_FFFC);
    }

    private static bool HasNestedSignature(byte[] data)
    {
        SignedCms? cms = CodeSignProvider.FromData(data.ToArray(), null, "file.cat").GetSignature();
        return cms != null && cms.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>().Any(static x => x.Oid.Value == "1.3.6.1.4.1.311.2.4.1");
    }

    /// <summary>Finds the start of the line holding the "Begin signature block" marker, in the script's own encoding.</summary>
    private static int FindSignatureBlock(byte[] data, string extension)
    {
        Encoding encoding = DetectEncoding(data);
        string text = encoding.GetString(data);
        int marker = text.IndexOf("Begin signature block", StringComparison.Ordinal);

        if (marker < 0)
            throw new InvalidDataException($"No signature block found in the {extension} output.");

        int lineStart = text.LastIndexOf('\n', marker) + 1;

        // GetString keeps the BOM as U+FEFF, so the byte count includes it
        return encoding.GetByteCount(text.AsSpan(0, lineStart));
    }

    /// <summary>Reads the Base64 lines between the signature block markers, without validating anything, so a broken signature can still be compared.</summary>
    private static byte[] ExtractScriptCms(byte[] data, string extension)
    {
        string text = DetectEncoding(data).GetString(data);
        int begin = text.IndexOf("Begin signature block", StringComparison.Ordinal);
        int end = text.IndexOf("End signature block", begin + 1, StringComparison.Ordinal);

        if (begin < 0 || end < 0)
            throw new InvalidDataException($"No signature block found in the {extension} output.");

        // Script lines are "# <base64>", XML lines are "<!-- <base64> -->", WSH lines "'' SIG '' <base64>" and "// SIG // <base64>"
        StringBuilder base64 = new StringBuilder();
        foreach (string line in text[(text.IndexOf('\n', begin) + 1)..text.LastIndexOf('\n', end)].Split('\n'))
            base64.Append(line[CommentPrefix(line).Length..].Trim().TrimEnd('>', '-').Trim());

        return Convert.FromBase64String(base64.ToString());
    }

    private static string CommentPrefix(string line) => Array.Find(["'' SIG '' ", "// SIG // ", "<!-- ", "# "], x => line.StartsWith(x, StringComparison.Ordinal)) ?? "";

    private static Encoding DetectEncoding(byte[] data)
    {
        if (data is [0xFF, 0xFE, ..])
            return new UnicodeEncoding(false, true);

        if (data is [0xFE, 0xFF, ..])
            return new UnicodeEncoding(true, true);

        if (data is [0xEF, 0xBB, 0xBF, ..])
            return new UTF8Encoding(true);

        // BOM-less UTF-16LE: the scripts start with ASCII, so the second byte is zero. Windows reads BOM-less big-endian files as 8-bit text.
        if (data is [not 0, 0, ..])
            return new UnicodeEncoding(false, false);

        // The markers are ASCII, so Latin1 finds them in UTF-8 and ANSI text alike, and keeps byte offsets one to one
        return Encoding.Latin1;
    }

    private static void Blank(byte[] data, int offset, int length) => data.AsSpan(offset, length).Clear();

    /// <summary>The entries must be the same, except the signature stream, which holds equal signatures by the CMS rules, or the same bytes after an edit.</summary>
    private static void CompareMsi(byte[] input, byte[] windows, byte[] ours, SigningCase tc, bool deterministic, List<string> failures)
    {
        const string signatureStream = "\u0005DigitalSignature";
        IReadOnlyList<CompoundFileEntry> w = ReadCompoundFile(windows);
        IReadOnlyList<CompoundFileEntry> o = ReadCompoundFile(ours);

        static string Describe(IEnumerable<CompoundFileEntry> entries) => string.Join(", ", entries.Select(x => x.Path.Replace("\u0005", "\\5", StringComparison.Ordinal)));

        if (!w.Select(x => x.Path).SequenceEqual(o.Select(x => x.Path), StringComparer.Ordinal))
        {
            failures.Add($"The installer entries differ: Windows [{Describe(w)}], FastCodeSign [{Describe(o)}].");
            return;
        }

        byte[]? windowsCms = null;
        byte[]? oursCms = null;

        for (int i = 0; i < w.Count; i++)
        {
            if (w[i].IsStorage != o[i].IsStorage || w[i].Clsid != o[i].Clsid)
                failures.Add($"The installer entry {Describe([w[i]])} differs in type or class.");
            else if (w[i].Path == signatureStream && !tc.IsEdit)
            {
                windowsCms = w[i].Data;
                oursCms = o[i].Data;
            }
            else if (!w[i].Data.AsSpan().SequenceEqual(o[i].Data))
                failures.Add($"The installer stream {Describe([w[i]])} differs (Windows {w[i].Data.Length} bytes, FastCodeSign {o[i].Data.Length}).");
        }

        if (windowsCms == null || oursCms == null)
        {
            if (!tc.IsEdit)
                failures.Add("The installer has no signature stream.");

            return;
        }

        bool appended = tc.Append && CodeSignProvider.FromData(input.ToArray(), null, "file" + tc.Extension).HasSignature();
        foreach (string diff in CmsComparer.Compare(windowsCms, oursCms, SigningKeys.Get(tc.Key), deterministic, tc.TimestampHash, appended))
            failures.Add("CMS " + diff);
    }

    private static IReadOnlyList<CompoundFileEntry> ReadCompoundFile(byte[] data)
    {
        string path = Workspace.NewFile(".msi");

        try
        {
            File.WriteAllBytes(path, data);
            return CompoundFileReader.Read(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    private static int Asn1Length(byte[] data)
    {
        AsnDecoder.ReadEncodedValue(data, AsnEncodingRules.BER, out _, out _, out int consumed);
        return consumed;
    }
}