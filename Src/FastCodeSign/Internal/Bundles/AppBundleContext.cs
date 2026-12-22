using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;

namespace Genbox.FastCodeSign.Internal.Bundles;

public class AppBundleContext : IContext
{
    public required string Identifier { get; init; }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    public required bool HasResources { get; init; }
    public required string BundlePath { get; init; }
    public required string BundleExecutablePath { get; init; }

    /// <summary>The directory sealed by CodeResources: Contents for an app, the current version for a versioned framework, and the bundle itself for a shallow bundle.</summary>
    public required string ContentsPath { get; init; }

    public required string InfoPlistPath { get; init; }

    /// <summary>True for a shallow bundle, where the resources are not in a separate Resources directory.</summary>
    public required bool IsShallow { get; init; }

    /// <summary>True for a versioned bundle (such as a framework), which is sealed in Versions/Current.</summary>
    internal bool IsVersioned { get; private init; }

    public bool IsSigned { get; private init; }

    public static bool IsBundlePath(string bundlePath) => Directory.Exists(bundlePath) && TryGetLayout(Path.GetFullPath(bundlePath), out _, out string? infoPlist, out _, out _) && File.Exists(infoPlist);

    public static AppBundleContext Create(string bundlePath)
    {
        string fullBundlePath = Path.GetFullPath(bundlePath);
        if (PathHelper.IsReparsePoint(fullBundlePath))
            throw new IOException("Signing a bundle through a symbolic link or reparse point is not supported.");

        if (!TryGetLayout(fullBundlePath, out string? contents, out string? plist, out string? executableDir, out bool isShallow))
            throw new DirectoryNotFoundException("Content directory not found");

        if (!PathHelper.IsPhysicalPathWithin(contents, fullBundlePath))
            throw new InvalidDataException("The bundle Contents directory resolves outside the bundle.");

        if (!File.Exists(plist))
            throw new FileNotFoundException("Info.plist file not found");

        (string executable, string identifier) = GetBundleInfo(plist);
        if (!IsSimpleFileName(executable))
            throw new InvalidDataException("CFBundleExecutable must be a simple filename.");

        string bundleExecutablePath = Path.GetFullPath(Path.Combine(executableDir, executable));

        if (!File.Exists(bundleExecutablePath))
            throw new FileNotFoundException("Main bundle executable file not found");

        if (!PathHelper.IsPhysicalPathWithin(bundleExecutablePath, fullBundlePath))
            throw new InvalidDataException("CFBundleExecutable resolves outside the bundle.");

        bool isSigned = File.Exists(Path.Combine(contents, "_CodeSignature", "CodeResources")) || File.Exists(Path.Combine(contents, "CodeResources"));

        using (FileAllocation file = new FileAllocation(bundleExecutablePath, true))
        {
            ReadOnlySpan<byte> span = file.GetReadOnlySpan();
            Models.MachObject[] objs = MachObjectHelper.GetMachObjects(span);

            if (objs.Length == 0)
                throw new InvalidDataException("Unable to find a valid mach object");

            IFormatHandler handler = new MachObjectFormatHandler();
            foreach (Models.MachObject fatObject in objs)
                isSigned |= handler.GetContext(fatObject.GetSpan(span)).IsSigned;
        }

        return new AppBundleContext
        {
            Identifier = identifier,
            HasResources = Directory.Exists(Path.Combine(contents, "Resources")),
            BundlePath = fullBundlePath,
            BundleExecutablePath = bundleExecutablePath,
            ContentsPath = contents,
            InfoPlistPath = plist,
            IsShallow = isShallow,
            IsSigned = isSigned,
            IsVersioned = !isShallow && !string.Equals(contents, Path.Combine(fullBundlePath, "Contents"), StringComparison.Ordinal)
        };
    }

    /// <summary>
    /// Checks the root of a versioned bundle like Apple's BundleDiskRep::validateFrameworkRoot, because nothing there is covered by the seal.
    /// Only Versions (holding version directories and the Current symlink), top-level symlinks into the current version, .DS_Store and module.map are allowed.
    /// A symlink lost in transit (for example by extracting on Windows) becomes an empty regular file. That cannot hold code, so it is treated as a lost symlink.
    /// </summary>
    internal bool HasValidRoot()
    {
        if (IsShallow)
            return true;

        if (!IsVersioned)
            return HasValidAppRoot();

        string versions = Path.Combine(BundlePath, "Versions");
        string version = Path.GetFileName(ContentsPath);
        bool hasCurrent = false;
        bool hasVersion = false;

        foreach (string entry in Directory.EnumerateFileSystemEntries(versions))
        {
            string name = Path.GetFileName(entry);
            FileAttributes attrs = File.GetAttributes(entry);

            if (name == "Current")
            {
                // Versions/Current must be a symlink to a version in the same directory
                if (!IsSymlinkOrLostSymlink(entry, attrs, out string? target) || (target != null && !IsVersionName(target.StartsWith("./", StringComparison.Ordinal) ? target[2..] : target)))
                    return false;

                hasCurrent = true;
            }
            else if (name == ".DS_Store")
            {
                if (!IsRegularFile(attrs))
                    return false;
            }
            else if (IsRealDirectory(attrs))
                hasVersion = true;
            else
                return false;
        }

        if (!hasCurrent || !hasVersion)
            return false;

        foreach (string entry in Directory.EnumerateFileSystemEntries(BundlePath))
        {
            string name = Path.GetFileName(entry);
            FileAttributes attrs = File.GetAttributes(entry);

            if (name == "Versions")
            {
                if (!IsRealDirectory(attrs))
                    return false;
            }
            else if (name == ".DS_Store")
            {
                if (!IsRegularFile(attrs))
                    return false;
            }
            else if (name == "module.map" && IsRegularFile(attrs))
            {
                // module.map may be a regular file, or a symlink into the current version like any other top-level entry
            }
            else if (!IsSymlinkOrLostSymlink(entry, attrs, out string? target) || (target != null && !IsCurrentVersionLink(target, name, version)))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Checks the root of a bundle with a Contents directory like Apple's BundleDiskRep::strictValidate, because nothing beside Contents is sealed: only Contents, a
    /// .DS_Store and a custom folder icon (Icon\r) may be there. Anything else is "unsealed contents present in the bundle root" (errSecCSUnsealedAppRoot), which
    /// codesign reports when it signs and when it verifies.
    /// </summary>
    private bool HasValidAppRoot()
    {
        foreach (string entry in Directory.EnumerateFileSystemEntries(BundlePath))
        {
            string name = Path.GetFileName(entry);
            FileAttributes attrs = File.GetAttributes(entry);

            bool allowed = name switch
            {
                "Contents" => IsRealDirectory(attrs),
                ".DS_Store" or "Icon\r" => IsRegularFile(attrs),
                _ => false
            };

            if (!allowed)
                return false;
        }

        return true;
    }

    private static bool IsRegularFile(FileAttributes attrs) => (attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.None;

    private static bool IsRealDirectory(FileAttributes attrs) => (attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory;

    private static bool IsSymlinkOrLostSymlink(string path, FileAttributes attrs, out string? target)
    {
        target = null;

        if ((attrs & FileAttributes.ReparsePoint) != FileAttributes.None)
        {
            FileSystemInfo info = (attrs & FileAttributes.Directory) != FileAttributes.None ? new DirectoryInfo(path) : new FileInfo(path);
            target = info.LinkTarget?.Replace('\\', '/');
            return target != null;
        }

        return IsRegularFile(attrs) && new FileInfo(path).Length == 0;
    }

    // Apple: ^(\./)?(\.\.[^/]+|\.?[^\./][^/]*)$ - a single path component that is not "." or ".."
    private static bool IsVersionName(string name) => name.Length != 0 && name != "." && name != ".." && name.IndexOf('/', StringComparison.Ordinal) < 0;

    // Apple: top-level symlinks must point to their namesake in the current version: ^(\./)?Versions/(Current|<version>)/<name>$
    private static bool IsCurrentVersionLink(string target, string name, string version)
    {
        if (target.StartsWith("./", StringComparison.Ordinal))
            target = target[2..];

        return string.Equals(target, $"Versions/Current/{name}", StringComparison.Ordinal) || string.Equals(target, $"Versions/{version}/{name}", StringComparison.Ordinal);
    }

    /// <summary>Finds the sealed directory and Info.plist the same way Apple's BundleDiskRep does: Contents first, then Versions/Current, then the bundle root.</summary>
    private static bool TryGetLayout(string bundlePath, [NotNullWhen(true)]out string? contents, [NotNullWhen(true)]out string? infoPlist, [NotNullWhen(true)]out string? executableDir, out bool isShallow)
    {
        isShallow = false;
        contents = Path.Combine(bundlePath, "Contents");

        // An app keeps its executable in Contents/MacOS and its Info.plist in Contents.
        if (Directory.Exists(contents))
        {
            infoPlist = Path.Combine(contents, "Info.plist");
            executableDir = Path.Combine(contents, "MacOS");
            return true;
        }

        // A versioned framework is sealed in its current version, which holds the executable and Resources/Info.plist.
        string versions = Path.Combine(bundlePath, "Versions");

        if (Directory.Exists(versions))
        {
            contents = GetCurrentVersion(versions);
            infoPlist = contents == null ? null : Path.Combine(contents, "Resources", "Info.plist");
            executableDir = contents;
            return contents != null;
        }

        // A shallow bundle keeps everything in its root.
        contents = bundlePath;
        infoPlist = Path.Combine(bundlePath, "Info.plist");
        executableDir = bundlePath;
        isShallow = true;
        return true;
    }

    private static string? GetCurrentVersion(string versions)
    {
        string current = Path.Combine(versions, "Current");

        if (Directory.Exists(current))
        {
            DirectoryInfo info = new DirectoryInfo(current);
            string version = info.LinkTarget == null ? current : info.ResolveLinkTarget(true)?.FullName ?? throw new IOException($"Unable to resolve symbolic link '{current}'.");
            version = Path.TrimEndingDirectorySeparator(Path.GetFullPath(version));

            if (!PathHelper.IsPhysicalPathWithin(version, versions) || PathHelper.IsPhysicalPathWithin(versions, version))
                throw new InvalidDataException("Versions/Current does not point to a framework version.");

            return version;
        }

        // Versions/Current is a symlink. Where it was lost (for example after extraction on Windows), only a single version is unambiguous.
        string[] candidates = Directory.GetDirectories(versions);
        return candidates.Length == 1 ? candidates[0] : null;
    }

    private static (string executable, string identifier) GetBundleInfo(string pListFile)
    {
        Dictionary<string, object> pList = PListSerializer.Deserialize(File.ReadAllBytes(pListFile));

        if (!pList.TryGetValue("CFBundleExecutable", out object? bundleExec))
            throw new InvalidDataException("CFBundleExecutable was not found");

        if (!pList.TryGetValue("CFBundleIdentifier", out object? bundleIdent))
            throw new InvalidDataException("CFBundleIdentifier was not found");

        if (bundleExec is not string executable || bundleIdent is not string identifier)
            throw new InvalidDataException("CFBundleExecutable and CFBundleIdentifier must be strings");

        return (executable, identifier);
    }

    private static bool IsSimpleFileName(string value) => value.Length != 0 && !Path.IsPathRooted(value) && value.IndexOf('/', StringComparison.Ordinal) < 0 && value.IndexOf('\\', StringComparison.Ordinal) < 0 && value != "." && value != "..";
}