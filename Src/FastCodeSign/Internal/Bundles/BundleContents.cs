using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;

namespace Genbox.FastCodeSign.Internal.Bundles;

internal static class BundleContents
{
    internal static NestedCode? TryResolveNestedCode(string path, bool isDirectory)
    {
        if (!isDirectory)
            return IsMachObjectFile(path) ? new NestedCode(path, path, CodeIdentifier.FromFileName(path), false) : null;

        // Like Apple's ResourceBuilder, only a directory with an extension is nested code. Apps, versioned frameworks and shallow bundles
        // are sealed with their own CodeResources. Any other directory is traversed so this bundle's seal covers its contents.
        if (!Path.GetFileName(path).Contains('.', StringComparison.Ordinal) || !AppBundleContext.IsBundlePath(path))
            return null;

        AppBundleContext context = AppBundleContext.Create(path);
        return new NestedCode(path, context.BundleExecutablePath, context.Identifier, true);
    }

    private static bool IsMachObjectFile(string path)
    {
        if (!File.Exists(path))
            return false;

        Span<byte> magicBytes = stackalloc byte[4];
        using FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Read(magicBytes) != magicBytes.Length)
            return false;

        MachMagic magic = (MachMagic)ReadUInt32BigEndian(magicBytes);
        return magic is MachMagic.MachMagicBE or MachMagic.MachMagicLE or MachMagic.MachMagic64BE or MachMagic.MachMagic64LE or MachMagic.FatMagicBE or MachMagic.FatMagicLE or MachMagic.FatMagic64BE or MachMagic.FatMagic64LE;
    }

    internal static IEnumerable<SealEntry> Scan(AppBundleContext context, ResourceRules rules)
    {
        string contents = context.ContentsPath;
        string executable = NormalizeRelativePath(Path.GetRelativePath(contents, context.BundleExecutablePath));
        Stack<string> directories = new Stack<string>();
        directories.Push(contents);

        while (directories.Count != 0)
        {
            string directory = directories.Pop();

            foreach (string entry in Directory.EnumerateFileSystemEntries(directory).Order(StringComparer.Ordinal))
            {
                string relative = NormalizeRelativePath(Path.GetRelativePath(contents, entry));
                if (relative == executable || relative == "CodeResources" || relative == "_CodeSignature" || relative.StartsWith("_CodeSignature/", StringComparison.Ordinal))
                    continue;

                FileAttributes attrs = File.GetAttributes(entry);
                bool isDirectory = (attrs & FileAttributes.Directory) != FileAttributes.None;
                bool isReparse = (attrs & FileAttributes.ReparsePoint) != FileAttributes.None;
                RuleDecision rule = rules.Evaluate(relative);

                // Bundles (including frameworks) in nested locations carry their own seal. Other directories are traversed so this bundle seals their contents.
                NestedCode? nested = !isReparse && rule.Nested ? TryResolveNestedCode(entry, isDirectory) : null;

                if (nested != null || !isDirectory || isReparse)
                    yield return new SealEntry(relative, entry, nested, rule);
                else
                    directories.Push(entry);
            }
        }
    }

    internal static bool TryResolveBundleRelativePath(string root, string relativePath, [NotNullWhen(true)]out string? fullPath)
    {
        fullPath = null;
        if (string.IsNullOrEmpty(relativePath) || Path.IsPathRooted(relativePath))
            return false;

        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string candidate = Path.GetFullPath(Path.Combine(normalizedRoot, relativePath.Replace('/', Path.DirectorySeparatorChar)));
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!candidate.StartsWith(normalizedRoot + Path.DirectorySeparatorChar, comparison))
            return false;

        fullPath = candidate;
        return true;
    }

    private static string NormalizeRelativePath(string path) => path.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
}