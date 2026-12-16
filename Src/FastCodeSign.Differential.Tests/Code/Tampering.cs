using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Mutations of signed files, and the signed inputs they apply to.</summary>
[SupportedOSPlatform("windows")]
internal static class Tampering
{
    internal static readonly Mutation[] PeMutations =
    [
        new Mutation("section byte flipped", s =>
        {
            (string _, uint offset, uint size) = PeLayout.Read(s).Sections.First(x => x.Size > 0);
            s[offset + (size / 2)] ^= 0xFF;
            return s;
        }, Expectation.BothReject),
        new Mutation("DOS stub byte flipped", s =>
        {
            s[0x4E] ^= 0x01;
            return s;
        }, Expectation.BothReject),
        new Mutation("CheckSum changed", s =>
        {
            int offset = PeLayout.Read(s).ChecksumOffset;
            WriteUInt32LittleEndian(s.AsSpan(offset), ReadUInt32LittleEndian(s.AsSpan(offset)) ^ 0x5A5A5A5A);
            return s;
        }, Expectation.BothAccept),
        new Mutation("signature value byte flipped", s =>
        {
            PeLayout layout = PeLayout.Read(s);
            byte[] cms = layout.GetFirstCms(s);
            byte[] signature = CmsComparer.SignedData.Read(cms).Signers[0].Signature;

            // Locate the signature value itself, so unsigned attributes such as a timestamp after it cannot move the flipped byte elsewhere
            int at = cms.AsSpan().IndexOf(signature);
            Assert.True(at >= 0 && cms.AsSpan(at + 1).IndexOf(signature) < 0, "The signature value is not found exactly once in the CMS.");
            s[layout.CertTableOffset + 8 + at + (signature.Length / 2)] ^= 0x01;
            return s;
        }, Expectation.BothReject),
        new Mutation("zero bytes appended to the certificate table", s => GrowTable(s, new byte[8]), Expectation.Agree),
        new Mutation("non-zero bytes appended to the certificate table", s => GrowTable(s, "PAYLOAD!"u8.ToArray()), Expectation.FastCodeSignRejects),
        new Mutation("bytes appended after the certificate table", s => [.. s, .. "PAYLOAD!"u8], Expectation.Agree),
        new Mutation("certificate table size reduced", s =>
        {
            int offset = PeLayout.Read(s).SecurityDirectoryOffset + 4;
            WriteUInt32LittleEndian(s.AsSpan(offset), ReadUInt32LittleEndian(s.AsSpan(offset)) - 8);
            return s;
        }, Expectation.Agree),
        new Mutation("WIN_CERTIFICATE length beyond the table", s =>
        {
            int offset = (int)PeLayout.Read(s).CertTableOffset;
            WriteUInt32LittleEndian(s.AsSpan(offset), ReadUInt32LittleEndian(s.AsSpan(offset)) + 16);
            return s;
        }, Expectation.Agree)
    ];

    internal static readonly Mutation[] ScriptMutations =
    [
        new Mutation("script character changed", s => EditText(s, t => t.Replace("Name", "Nome", StringComparison.Ordinal)), Expectation.BothReject),
        new Mutation("line endings before the block converted to LF", s => EditText(s, t =>
        {
            int block = BlockStart(t);
            return t[..block].Replace("\r\n", "\n", StringComparison.Ordinal) + t[block..];
        }), Expectation.BothReject),
        new Mutation("code line inserted inside the signature block", s => EditText(s, t =>
        {
            int afterBegin = t.IndexOf('\n', t.IndexOf("SIG # Begin signature block", StringComparison.Ordinal)) + 1;
            return t[..afterBegin] + "Write-Output 'injected'\r\n" + t[afterBegin..];
        }), Expectation.BothReject),
        new Mutation("signature line removed", s => EditText(s, t =>
        {
            int afterBegin = t.IndexOf('\n', t.IndexOf("SIG # Begin signature block", StringComparison.Ordinal)) + 1;
            int next = t.IndexOf('\n', afterBegin) + 1;
            return t[..afterBegin] + t[next..];
        }), Expectation.BothReject),
        new Mutation("text appended after the signature block", s => EditText(s, t => t + "Write-Output 'appended'\r\n"), Expectation.Agree),
        new Mutation("BOM removed", s => s switch
        {
            [0xEF, 0xBB, 0xBF, ..] => s[3..],
            [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..] => s[2..],
            _ => throw new InvalidOperationException("The input has no BOM to remove.")
        }, Expectation.Agree)
    ];

    /// <summary>Signed PE inputs: FastCodeSign signs each with RSA-2048 and SHA-256 before it is tampered with.</summary>
    internal static IEnumerable<(string Name, string Extension, byte[] Signed)> PeInputs()
        => PeCases.TamperInputs().Select(x => (x.Name, x.Extension, Signers.SignWithFastCodeSign(x.Data, x.Extension, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256)));

    internal static IEnumerable<(string Name, string Extension, byte[] Signed)> ScriptInputs()
    {
        foreach ((string ext, string name, Encoding encoding) in new[] { (".ps1", "ps1 utf8-bom", Encoding.UTF8), (".ps1", "ps1 utf16le-bom", Encoding.Unicode), (".ps1xml", "ps1xml utf8-bom", Encoding.UTF8) })
        {
            byte[] data = [.. encoding.GetPreamble(), .. encoding.GetBytes(ScriptCases.Text(ext, false, "\r\n", true))];
            yield return (name, ext, Signers.SignWithFastCodeSign(data, ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256));
        }
    }

    private static byte[] GrowTable(byte[] s, byte[] extra)
    {
        int offset = PeLayout.Read(s).SecurityDirectoryOffset + 4;
        WriteUInt32LittleEndian(s.AsSpan(offset), ReadUInt32LittleEndian(s.AsSpan(offset)) + (uint)extra.Length);
        return [.. s, .. extra];
    }

    private static int BlockStart(string text)
    {
        int marker = text.IndexOf("SIG # Begin signature block", StringComparison.Ordinal);
        return text.LastIndexOf('\n', marker) + 1;
    }

    /// <summary>Decodes the script with its BOM's encoding, edits the text, and encodes it the same way.</summary>
    private static byte[] EditText(byte[] data, Func<string, string> edit)
    {
        (Encoding encoding, int bom) = data switch
        {
            [0xFF, 0xFE, ..] => (Encoding.Unicode, 2),
            [0xFE, 0xFF, ..] => (Encoding.BigEndianUnicode, 2),
            [0xEF, 0xBB, 0xBF, ..] => (Encoding.UTF8, 3),
            _ => (Encoding.UTF8, 0)
        };

        string text = edit(encoding.GetString(data, bom, data.Length - bom));
        return [.. data.AsSpan(0, bom), .. encoding.GetBytes(text)];
    }
}
