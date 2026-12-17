using System.Runtime.Versioning;
using Genbox.FastCodeSign.Allocations;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Removes the signature of a Mach-O file with codesign --remove-signature and with FastCodeSign, and requires identical files.</summary>
[SupportedOSPlatform("macos")]
internal static class MachRemoval
{
    private static readonly Lazy<Dictionary<string, Func<byte[]>>> All = new Lazy<Dictionary<string, Func<byte[]>>>(() => Build().ToDictionary(x => x.Id, x => x.Input, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;

    private static IEnumerable<(string Id, Func<byte[]> Input)> Build()
    {
        Func<byte[]> exe = () => MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0");
        Func<byte[]> large = () => MachCases.Compile(MachCases.LargeSource, "exe", "x86_64", "11.0");
        Func<byte[]> dylib = () => MachCases.Compile(MachCases.SmallSource, "dylib", "x86_64", "11.0");
        Func<byte[]> fat = () => MachCases.Lipo(MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));

        yield return ("adhoc/x86_64/exe", () => Sign(exe(), "--sign", "-"));
        yield return ("adhoc/x86_64/large", () => Sign(large(), "--sign", "-"));
        yield return ("adhoc/x86_64/dylib", () => Sign(dylib(), "--sign", "-"));
        yield return ("adhoc/fat/exe", () => Sign(fat(), "--sign", "-"));
        yield return ("linker-signed/arm64/exe", () => MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        yield return ("certificate/x86_64/exe", () => Sign(exe(), "--sign", MacKeychain.GetIdentity(KeyKind.Rsa2048), "--keychain", MacKeychain.KeychainPath, "--timestamp=none"));
        yield return ("certificate/fat/exe", () => Sign(fat(), "--sign", MacKeychain.GetIdentity(KeyKind.Rsa2048), "--keychain", MacKeychain.KeychainPath, "--timestamp=none"));
    }

    private static byte[] Sign(byte[] input, params string[] args) => Codesign(input, ["--force", .. args]);

    private static byte[] Codesign(byte[] input, string[] args)
    {
        string path = Workspace.NewFile("");
        File.WriteAllBytes(path, input);

        try
        {
            MacTools.RunChecked(MacTools.Codesign, [.. args, path]);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    internal static void Run(string id)
    {
        byte[] input = All.Value[id]();
        byte[] expected = Codesign(input, ["--remove-signature"]);

        MemoryAllocation allocation = new MemoryAllocation(input.ToArray());
        Assert.True(CodeSignProvider.FromAllocation(allocation, null, "file", true).TryRemoveSignature(true), "FastCodeSign found no signature to remove.");
        byte[] actual = allocation.GetSpan().ToArray();

        if (expected.AsSpan().SequenceEqual(actual))
            return;

        int first = expected.AsSpan().CommonPrefixLength(actual);
        int differences = Enumerable.Range(0, Math.Min(expected.Length, actual.Length)).Count(i => expected[i] != actual[i]);
        Assert.Fail($"{id}: codesign leaves {expected.Length} bytes, FastCodeSign {actual.Length}; {differences} bytes differ, the first at 0x{first:x} (codesign {Byte(expected, first)}, FastCodeSign {Byte(actual, first)})");
    }

    private static string Byte(byte[] data, int index) => index < data.Length ? $"0x{data[index]:x2}" : "end of file";
}
