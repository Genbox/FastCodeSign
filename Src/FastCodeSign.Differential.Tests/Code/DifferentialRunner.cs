using System.Formats.Asn1;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Signs one case with both signers, compares the outputs and checks that each side verifies the other's signature.</summary>
[SupportedOSPlatform("windows")]
internal static class DifferentialRunner
{
    /// <summary>Runs the case and fails the test on any difference that is not tolerated. Returns the known differences it saw.</summary>
    internal static KnownDifference Run(SigningCase tc, FileFormat format)
    {
        X509Certificate2 certificate = SigningKeys.Get(tc.Key);
        byte[] input = tc.Input();

        byte[]? windows = null;
        byte[]? ours = null;
        Exception? windowsError = null;
        Exception? oursError = null;

        try
        {
            windows = Signers.SignWithWindows(input, tc.Extension, certificate, tc.Hash, tc.TimestampHash, SigningKeys.GetAdditionalCertificates(tc.Key));
        }
        catch (InvalidOperationException ex)
        {
            windowsError = ex;
        }

        try
        {
            ours = Signers.SignWithFastCodeSign(input, tc.Extension, certificate, tc.Hash, tc.TimestampHash, SigningKeys.GetAdditionalCertificates(tc.Key));
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            oursError = ex;
        }

        List<string> failures = [];
        KnownDifference observed = KnownDifference.None;

        if (tc.FastCodeSignRefuses != null)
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

            if (oursError is not InvalidDataException)
                failures.Add($"FastCodeSign was expected to refuse this input with InvalidDataException, but {(oursError == null ? "it signed it" : "threw " + oursError.GetType().Name + ": " + oursError.Message)}.");
        }
        else if (windowsError != null && oursError != null)
            failures.Add($"Both signers refused the input, so nothing was compared. Windows: {windowsError.Message} FastCodeSign threw {oursError.GetType().Name}: {oursError.Message}");
        else if (windowsError != null && SigningKeys.IsExpired(tc.Key))
        {
            observed |= KnownDifference.SignsWithExpiredCertificate;

            if (!KnownDifferences.IsTolerated(KnownDifference.SignsWithExpiredCertificate))
                failures.Add($"Windows refused to sign with the expired certificate, but FastCodeSign signed it. Windows: {windowsError.Message}");

            // With nothing to compare, FastCodeSign's signature must still be intact and its certificate expired to both verifiers
            if (!Signers.WindowsAcceptsIntegrity(ours!, tc.Extension, out WinVerifyTrustResult result) && result != WinVerifyTrustResult.CERT_E_EXPIRED)
                failures.Add($"WinVerifyTrust returns {result} for the FastCodeSign signature with the expired certificate; expected CERT_E_EXPIRED.");

            CodeSignVerificationResult own = Signers.VerifyWithFastCodeSign(ours!, tc.Extension, certificate);
            if (own.IntegrityStatus != SignatureIntegrityStatus.Valid || own.TrustStatus != CertificateTrustStatus.Untrusted)
                failures.Add($"FastCodeSign verifies its signature with the expired certificate as integrity {own.IntegrityStatus}, trust {own.TrustStatus}; expected Valid and Untrusted.");
        }
        else if (windowsError != null)
            failures.Add($"Windows refused to sign, but FastCodeSign signed it. Windows: {windowsError.Message}");
        else if (oursError != null)
            failures.Add($"FastCodeSign refused to sign, but Windows signed it. FastCodeSign threw {oursError.GetType().Name}: {oursError.Message}");
        else
        {
            try
            {
                CompareOutputs(windows!, ours!, tc, format, failures, ref observed);
            }
            catch (Exception ex) when (ex is InvalidDataException or AsnContentException or ArgumentException)
            {
                failures.Add($"The outputs could not be compared: {ex.GetType().Name}: {ex.Message}");
            }

            CrossVerify(windows!, ours!, tc, certificate, failures);
        }

        if (observed != KnownDifference.None)
            TestContext.Current.TestOutputHelper?.WriteLine($"Tolerated known differences: {observed}");

        if (failures.Count == 0)
            return observed;

        string artifacts = Workspace.SaveArtifacts(tc.Id, tc.Extension, ("input", input), ("windows", windows), ("fastcodesign", ours));
        Assert.Fail($"{tc.Id}:{Environment.NewLine}- {string.Join(Environment.NewLine + "- ", failures)}{Environment.NewLine}Files: {artifacts}");
        return observed;
    }

    private static void CompareOutputs(byte[] windows, byte[] ours, SigningCase tc, FileFormat format, List<string> failures, ref KnownDifference observed)
    {
        bool deterministic = SigningKeys.IsDeterministic(tc.Key);

        if (deterministic && windows.AsSpan().SequenceEqual(ours))
            return;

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

        foreach (string diff in CmsComparer.Compare(windowsCms, oursCms, SigningKeys.Get(tc.Key), deterministic, tc.TimestampHash, ref observed))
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

        var w = Read(windows, wl, windowsCms);
        var o = Read(ours, ol, oursCms);

        if (w.RevisionType != o.RevisionType)
            failures.Add($"WIN_CERTIFICATE revision/type: Windows 0x{w.RevisionType:X8}, FastCodeSign 0x{o.RevisionType:X8}.");

        if (w.PadAfterEntry != o.PadAfterEntry || (w.Length % 8 == 0) != (o.Length % 8 == 0))
            failures.Add($"Certificate table padding: Windows puts {w.PadInEntry} bytes in the entry and {w.PadAfterEntry} after it, FastCodeSign {o.PadInEntry} and {o.PadAfterEntry}.");

        if (!o.ZeroPadding)
            failures.Add("FastCodeSign's certificate table padding is not zero.");

        if (ol.CertTableOffset + ol.CertTableSize != ours.Length)
            failures.Add("FastCodeSign's certificate table does not end at the end of the file.");
    }

    /// <summary>
    /// The marker lines, the comment decoration of every line and the wrapping must match Windows. The CMS lengths differ while known differences remain,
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

                if (line.Contains("SIG #", StringComparison.Ordinal) || line.Length == 0)
                    described = line.Replace("\r", "\\r", StringComparison.Ordinal);
                else
                {
                    // The comment decoration around the Base64: "# " for scripts, "<!-- " and " -->" for XML
                    int first = line.AsSpan().IndexOfAnyExcept(" #<!-");
                    int last = line.TrimEnd('\r').TrimEnd(" ->".ToCharArray()).Length;
                    bool lastBase64Line = i + 1 < lines.Length && lines[i + 1].Contains("SIG # End", StringComparison.Ordinal);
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

        CertificateTrustStatus expectedTrust = expectedWindows == null && !SigningKeys.IsWrongUsage(tc.Key) ? CertificateTrustStatus.Trusted : CertificateTrustStatus.Untrusted;

        CheckWindows(ours, "the FastCodeSign signature");
        CheckWindows(windows, "its own signature");

        try
        {
            CodeSignVerificationResult verification = Signers.VerifyWithFastCodeSign(windows, tc.Extension, certificate);

            if (verification.IntegrityStatus != SignatureIntegrityStatus.Valid || verification.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify the Windows signature as expected (integrity Valid, trust {expectedTrust}): integrity {verification.IntegrityStatus}, trust {verification.TrustStatus}. {verification.Diagnostic} {Chains(verification)}");

            if (tc.TimestampHash != null && verification.Signers is not [{ TimestampStatus: TimestampVerificationStatus.Trusted }])
                failures.Add($"FastCodeSign does not verify the Windows timestamp: {string.Join(", ", verification.Signers.Select(x => x.TimestampStatus))}.");

            CodeSignVerificationResult own = Signers.VerifyWithFastCodeSign(ours, tc.Extension, certificate);

            if (own.IntegrityStatus != SignatureIntegrityStatus.Valid || own.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify its own signature as expected (integrity Valid, trust {expectedTrust}): integrity {own.IntegrityStatus}, trust {own.TrustStatus}. {own.Diagnostic} {Chains(own)}");

            if (tc.TimestampHash != null && own.Signers is not [{ TimestampStatus: TimestampVerificationStatus.Trusted }])
                failures.Add($"FastCodeSign does not verify its own timestamp: {string.Join(", ", own.Signers.Select(x => x.TimestampStatus))}.");
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            failures.Add($"FastCodeSign throws when verifying: {ex.GetType().Name}: {ex.Message}");
        }

        void CheckWindows(byte[] data, string what)
        {
            bool accepted = Signers.WindowsAcceptsIntegrity(data, tc.Extension, out WinVerifyTrustResult result);

            if (expectedWindows is WinVerifyTrustResult expected ? result != expected : !accepted)
                failures.Add($"WinVerifyTrust returns {result} for {what}; expected {(expectedWindows?.ToString() ?? "SUCCESS or CERT_E_UNTRUSTEDROOT")}.");
        }

        static string Chains(CodeSignVerificationResult result) => string.Join("; ", result.Signers.Select(x => $"[{string.Join(", ", x.ChainStatuses.Select(s => s.Status))}]"));
    }

    /// <summary>Finds the start of the line holding the "SIG # Begin signature block" marker, in the script's own encoding.</summary>
    private static int FindSignatureBlock(byte[] data, string extension)
    {
        Encoding encoding = DetectEncoding(data);
        string text = encoding.GetString(data);
        int marker = text.IndexOf("SIG # Begin signature block", StringComparison.Ordinal);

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
        int begin = text.IndexOf("SIG # Begin signature block", StringComparison.Ordinal);
        int end = text.IndexOf("SIG # End signature block", begin + 1, StringComparison.Ordinal);

        if (begin < 0 || end < 0)
            throw new InvalidDataException($"No signature block found in the {extension} output.");

        // Script lines are "# <base64>", XML lines are "<!-- <base64> -->"
        StringBuilder base64 = new StringBuilder();
        foreach (string line in text[(text.IndexOf('\n', begin) + 1)..text.LastIndexOf('\n', end)].Split('\n'))
            base64.Append(line.Trim().TrimStart('#', '<', '!', '-').TrimEnd('>', '-').Trim());

        return Convert.FromBase64String(base64.ToString());
    }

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
}
