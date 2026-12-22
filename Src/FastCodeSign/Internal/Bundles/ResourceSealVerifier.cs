using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Internal.Bundles;

internal static class ResourceSealVerifier
{
    internal static bool Verify(AppBundleContext context)
    {
        string codeResourcesPath = Path.Combine(context.ContentsPath, "_CodeSignature", "CodeResources");
        byte[] codeResourcesBytes = File.ReadAllBytes(codeResourcesPath);

        // FCS-003: Trust the on-disk special-slot inputs only after matching their exact sealed bytes in every architecture.
        if (!VerifySpecialSlots(context, codeResourcesBytes, File.ReadAllBytes(context.InfoPlistPath)))
            return false;

        // Deserialize the property list
        Dictionary<string, object> pList = PListSerializer.Deserialize(codeResourcesBytes);
        if (!pList.TryGetValue("files2", out object? filesObject) || filesObject is not Dictionary<string, object> files2 || !pList.TryGetValue("rules2", out object? rulesObject) || rulesObject is not Dictionary<string, object> rules2)
            return false;

        ResourceRules rules;

        try
        {
            rules = new ResourceRules(rules2);
        }
        catch (InvalidDataException)
        {
            return false;
        }

        string contents = context.ContentsPath;
        HashSet<string> scanned = new HashSet<string>(StringComparer.Ordinal);

        foreach (SealEntry entry in BundleContents.Scan(context, rules))
        {
            string relativePath = entry.RelativePath;
            RuleDecision rule = entry.Rule;

            // Like Apple's ResourceBuilder, entries that no rule matches or that an omit rule matches are not part of the seal.
            if (!rule.Matched || rule.Omit)
                continue;

            scanned.Add(relativePath);

            if (entry.NestedCode != null && !rule.Nested)
                return false;

            if (!files2.TryGetValue(relativePath, out object? value))
                return false;

            if (entry.NestedCode != null != IsNestedEntry(value))
                return false;
        }

        foreach ((string relativePath, object value) in files2)
        {
            // Like Apple's validateResources, a sealed entry that the scan did not reach is left over: it is missing unless it is optional.
            if (!scanned.Contains(relativePath))
            {
                if (IsOptionalEntry(value))
                    continue;

                return false;
            }

            if (!ValidateFiles2Entry(contents, relativePath, value))
                return false;
        }

        return true;
    }

    private static bool ValidateFiles2Entry(string contentsRoot, string relativePath, object value)
    {
        if (!BundleContents.TryResolveBundleRelativePath(contentsRoot, relativePath, out string? fullPath))
            return false;

        // A hash seal covers a regular file only. Apple reports a symlink in its place as an altered resource.
        if (value is byte[] hashBytes)
            return IsRegularFile(fullPath) && ValidateFileHash(fullPath, hashBytes, HashAlgorithmName.SHA256);

        if (value is not Dictionary<string, object> dict)
            throw new InvalidDataException($"Unsupported CodeResources entry type for '{relativePath}'.");

        // Apple's validator accepts a sealed resource marked optional that is absent. When it is present, it must still match its seal.
        if (dict.TryGetValue("optional", out object? optionalObj) && optionalObj is true && !PathExists(fullPath))
            return true;

        if (dict.TryGetValue("cdhash", out object? cdHashObj) && cdHashObj is byte[] cdHash)
        {
            NestedCode? nested = BundleContents.TryResolveNestedCode(fullPath, Directory.Exists(fullPath));
            if (nested == null)
                return false;

            if (!dict.TryGetValue("requirement", out object? requirementObj) || requirementObj is not string requirement)
                return false;

            if (!ValidateExecutableCdHash(nested.ExecutablePath, cdHash, requirement))
                return false;

            // FCS-003: Nested bundles recurse; standalone nested Mach-O code must validate every architecture.
            return !nested.IsBundle || CodeSignProvider.FromBundle(nested.SealPath).HasValidSignature();
        }

        if (dict.TryGetValue("symlink", out object? symlinkObj) && symlinkObj is string expectedTarget)
        {
            if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
                return false;

            FileAttributes attrs = File.GetAttributes(fullPath);
            if ((attrs & FileAttributes.ReparsePoint) == FileAttributes.None)
                return false;

            FileSystemInfo fsi = (attrs & FileAttributes.Directory) != FileAttributes.None ? new DirectoryInfo(fullPath) : new FileInfo(fullPath);
            return string.Equals(fsi.LinkTarget, expectedTarget, StringComparison.Ordinal);
        }

        // A file is sealed with a hash for each of the bundle's CodeDirectory hashes. Every hash there must match, and there must be one.
        bool hashed = false;

        foreach (HashAlgorithmName algorithm in (HashAlgorithmName[])[HashAlgorithmName.SHA1, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384])
        {
            if (!dict.TryGetValue(HashKey(algorithm), out object? hashObj))
                continue;

            if (hashObj is not byte[] hash || !IsRegularFile(fullPath) || !ValidateFileHash(fullPath, hash, algorithm))
                return false;

            hashed = true;
        }

        return hashed;
    }

    /// <summary>The key of a file's hash in the seal, as Apple's ResourceBuilder::hashName names it: "hash" for SHA-1, otherwise "hash" and the CodeDirectory hash type.</summary>
    internal static string HashKey(HashAlgorithmName algorithm) => algorithm == HashAlgorithmName.SHA1 ? "hash" : "hash" + CodeDirectoryBuilder.GetHashType(algorithm).ToString(CultureInfo.InvariantCulture);

    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    [SuppressMessage("Security", "S4790:Using weak hashing algorithms is security-sensitive", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    private static bool ValidateFileHash(string fullPath, byte[] expectedHash, HashAlgorithmName algo)
    {
        if (!File.Exists(fullPath))
            return false;

        using FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] actual = CryptographicOperations.HashData(algo, fs);
        return expectedHash.SequenceEqual(actual);
    }

    private static bool ValidateExecutableCdHash(string executablePath, byte[] expectedCdHash, string expectedRequirementText)
    {
        IFormatHandler formatHandler = new MachObjectFormatHandler();

        using FileAllocation allocation = new FileAllocation(executablePath, true);
        ReadOnlySpan<byte> span = allocation.GetReadOnlySpan();

        Models.MachObject[] objs = MachObjectHelper.GetMachObjects(span);

        if (objs.Length == 0)
            return ValidateNestedSlice(formatHandler, span, expectedCdHash, expectedRequirementText, out bool matchesCdHash) && matchesCdHash && MatchesAdHocRequirement(span, objs, expectedRequirementText);

        bool anyCdHashMatch = false;

        for (int i = 0; i < objs.Length; i++)
        {
            ReadOnlySpan<byte> objSpan = objs[i].GetSpan(span);
            if (!ValidateNestedSlice(formatHandler, objSpan, expectedCdHash, expectedRequirementText, out bool matchesCdHash))
                return false;

            anyCdHashMatch |= matchesCdHash;
        }

        return anyCdHashMatch && MatchesAdHocRequirement(span, objs, expectedRequirementText);
    }

    /// <summary>Ad hoc code has no requirement of its own: the seal names any of the CDHashes of all its slices. Signed code's requirement is checked per slice.</summary>
    private static bool MatchesAdHocRequirement(ReadOnlySpan<byte> span, Models.MachObject[] objs, string expectedRequirementText)
    {
        List<byte[]> cdHashes = [];

        foreach (int index in NestedCodeSeal.SliceOrder(span))
        {
            ReadOnlySpan<byte> slice = objs.Length == 0 ? span : objs[index].GetSpan(span);
            MachOContext context = MachOContext.Create(slice);
            if (!MachObjectFormatHandler.IsAdHoc(context, slice))
                return true;

            // Ad hoc code signed with a designated requirement is named by it
            if (cdHashes.Count == 0 && NestedCodeSeal.ExplicitRequirement(context, slice) is {} requirement)
                return string.Equals(requirement, expectedRequirementText, StringComparison.Ordinal);

            cdHashes.AddRange(NestedCodeSeal.CdHashes(context, slice).Select(static x => x.Hash));
        }

        return string.Equals(NestedCodeSeal.AdHocRequirement(cdHashes), expectedRequirementText, StringComparison.Ordinal);
    }

    private static bool ValidateNestedSlice(IFormatHandler handler, ReadOnlySpan<byte> objSpan, byte[] expectedCdHash, string expectedRequirementText, out bool matchesCdHash)
    {
        matchesCdHash = false;
        IContext machContext = handler.GetContext(objSpan);

        if (!machContext.IsSigned)
            return false;

        if (MachObjectFormatHandler.IsAdHoc((MachOContext)machContext, objSpan))
        {
            // Ad hoc code is identified by its CDHash alone, which the seal names as its requirement
            byte[] adHocCdHash;

            try
            {
                adHocCdHash = MachObjectFormatHandler.VerifyAdHoc((MachOContext)machContext, objSpan);
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException)
            {
                return false;
            }

            // The requirement names the CDHashes of all slices, which ValidateExecutableCdHash checks
            matchesCdHash = adHocCdHash.SequenceEqual(expectedCdHash);
            return true;
        }

        ReadOnlySpan<byte> signatureBytes = handler.ExtractSignature(machContext, objSpan);
        SignedCms signedCms = new SignedCms();
        signedCms.Decode(signatureBytes);

        try
        {
            handler.CheckSignature(machContext, objSpan, signedCms);
        }
        catch (CryptographicException)
        {
            return false;
        }

        if (!handler.ExtractHashFromSignedCms(signedCms, out byte[]? digest, out HashAlgorithmName algorithm) || !digest.SequenceEqual(handler.ComputeHash(machContext, objSpan, algorithm)))
            return false;

        if (!MachObjectFormatHandler.TryExtractSpecialSlot((MachOContext)machContext, objSpan, CsSlot.Requirements, out ReadOnlySpan<byte> requirements))
            return false;

        try
        {
            if (!string.Equals(Requirements.GetDesignatedRequirementText(requirements), expectedRequirementText, StringComparison.Ordinal))
                return false;
        }
        catch (InvalidDataException)
        {
            return false;
        }

        // The seal names nested code by the hash of its strongest CodeDirectory, which the signature check has bound to the CMS
        if (!MachObjectFormatHandler.TryGetCdHash(signedCms, out byte[]? cdHash))
            return false;

        matchesCdHash = cdHash.SequenceEqual(expectedCdHash);
        return true;
    }

    private static bool VerifySpecialSlots(AppBundleContext context, byte[] codeResources, byte[] infoPlist)
    {
        IFormatHandler handler = new MachObjectFormatHandler();
        using FileAllocation allocation = new FileAllocation(context.BundleExecutablePath, true);
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();

        foreach (Models.MachObject machObject in MachObjectHelper.GetMachObjects(data))
        {
            ReadOnlySpan<byte> slice = machObject.GetSpan(data);
            MachOContext machContext = (MachOContext)handler.GetContext(slice);

            if (!MachObjectFormatHandler.VerifySpecialSlot(machContext, slice, CsSlot.ResourceDir, codeResources))
                return false;

            if (!MachObjectFormatHandler.VerifySpecialSlot(machContext, slice, CsSlot.Info, infoPlist))
                return false;
        }

        return true;
    }

    private static bool PathExists(string path)
    {
        try
        {
            // GetAttributes does not follow symlinks, so a dangling symlink still counts as present.
            File.GetAttributes(path);
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    private static bool IsRegularFile(string path) => File.Exists(path) && (File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) == FileAttributes.None;

    private static bool IsOptionalEntry(object value) => value is Dictionary<string, object> dict && dict.TryGetValue("optional", out object? optional) && optional is true;

    private static bool IsNestedEntry(object value) => value is Dictionary<string, object> dict && dict.TryGetValue("cdhash", out object? cdhash) && cdhash is byte[];
}