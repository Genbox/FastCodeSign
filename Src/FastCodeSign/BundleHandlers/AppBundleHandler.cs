using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.Bundles;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.BundleHandlers;

public sealed class AppBundleHandler : IBundleHandler
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);

    public IContext GetContext(string path) => AppBundleContext.Create(path);

    public bool IsBundlePath(string path) => AppBundleContext.IsBundlePath(path);

    public BundleSignature CreateSignature(IContext context, SignOptions signOptions, IBundleOptions? bundleOptions = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(signOptions);

        AppBundleContext obj = (AppBundleContext)context;
        AppBundleOptions opt = bundleOptions == null ? new AppBundleOptions() : (AppBundleOptions)bundleOptions;

        // Like codesign, refuse to sign a framework whose root holds content that the seal would not cover (errSecCSUnsealedFrameworkRoot).
        if (!obj.HasValidFrameworkRoot())
            throw new InvalidDataException($"Unsealed contents are present in the root directory of the framework '{obj.BundlePath}'.");

        Requirements? req = opt.Requirements;

        if (req == null)
        {
            if (signOptions.Certificate.IsAppleDeveloperCertificate())
                req = Requirements.CreateAppleDevDefault(obj.Identifier, signOptions.Certificate);
            else
                req = Requirements.CreateDefault(obj.Identifier, signOptions.Certificate);
        }

        byte[] requirementsBytes = req.ToArray();

        Entitlements? entitlements = opt.Entitlements;

        ExecSegFlags segmentFlags = ExecSegFlags.MainBinary;
        byte[]? entitlementsXmlBytes = null;
        byte[]? entitlementsDerBytes = null;

        if (entitlements != null)
        {
            segmentFlags |= MachObjectFormatHandler.GetExecSegFlags(entitlements);
            entitlementsXmlBytes = entitlements.EncodeAsXml();
            entitlementsDerBytes = entitlements.EncodeAsDer();
        }

        Dictionary<string, object> signingRules2 = opt.ResourcesPropertyList?.TryGetValue("rules2", out object? customRules) == true && customRules is Dictionary<string, object> customRules2 ? customRules2 : BuildRules2(obj.IsShallow);

        // FCS-002: Nested code is signed before the parent envelope captures its CodeDirectory hash.
        string? teamId = opt.TeamId ?? (signOptions.Certificate.IsAppleDeveloperCertificate() ? signOptions.Certificate.GetTeamId() : null);
        CdFlags codeDirectoryFlags = MachObjectFormatHandler.GetCodeDirectoryFlags(opt.SigningFlags);
        SignNestedCode(obj, signOptions, signingRules2, teamId, opt.SigningFlags);

        Dictionary<string, object> pList = opt.ResourcesPropertyList ?? BuildPList(obj, signOptions.Certificate);
        byte[] resourcesBytes = SerializePList(pList);

        Dictionary<string, object>? propertyList = opt.InfoPropertyList;
        byte[] infoBytes = File.ReadAllBytes(obj.InfoPlistPath);
        if (propertyList != null && !SerializePList(propertyList).AsSpan().SequenceEqual(infoBytes))
            throw new InvalidOperationException("InfoPropertyList must serialize to the exact on-disk Info.plist bytes.");

        IFormatHandler handler = new MachObjectFormatHandler();
        using FileAllocation file = new FileAllocation(obj.BundleExecutablePath);
        ReadOnlySpan<byte> dataSpan = file.GetReadOnlySpan();

        MachObject[] objs = MachObjectHelper.GetMachObjects(dataSpan);
        Signature[] signatures = new Signature[objs.Length];

        for (int i = 0; i < objs.Length; i++)
        {
            ReadOnlySpan<byte> objSpan = objs[i].GetSpan(dataSpan);
            MachOContext machOContext = (MachOContext)handler.GetContext(objSpan);
            signatures[i] = MachObjectFormatHandler.CreateSignature(machOContext, objSpan, signOptions, obj.Identifier, teamId, codeDirectoryFlags, segmentFlags, requirementsBytes, entitlementsXmlBytes, entitlementsDerBytes, resourcesBytes, infoBytes, null);
        }

        // Sign the resources
        return new BundleSignature(signatures, new AppBundleInfo { CodeResources = pList, CodeResourcesBytes = resourcesBytes });
    }

    void IBundleHandler.WriteSignature(IContext context, BundleSignature signature)
    {
        AppBundleContext obj = (AppBundleContext)context;
        AppBundleInfo info = (AppBundleInfo)signature.BundleInfo!;

        // Write the Content/_CodeSignature/CodeResources file if we have it
        string codeSigPath = Path.Combine(obj.ContentsPath, "_CodeSignature");

        if (!Directory.Exists(codeSigPath))
            Directory.CreateDirectory(codeSigPath);

        string codeResFile = Path.Combine(codeSigPath, "CodeResources");
        using FileStream fs = File.Create(codeResFile);

        // FCS-002: Write the exact CodeResources bytes hashed into the executable's ResourceDir special slot.
        fs.Write(info.CodeResourcesBytes);

        // Write the signature(s) to the mach object file
        using FileAllocation file = new FileAllocation(obj.BundleExecutablePath);
        ReadOnlySpan<byte> span = file.GetReadOnlySpan();

        MachObject[] machObjects = MachObjectHelper.GetMachObjects(span);
        Debug.Assert(signature.Signatures.Length == machObjects.Length, "The number of signatures does not match the number of mach object slices.");

        MachObjectSignatureHelper.WriteSignatures(file, machObjects, signature.Signatures);
    }

    public SignatureComponent RemoveSignature(IContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        AppBundleContext obj = (AppBundleContext)context;
        SignatureComponent removed = SignatureComponent.None;

        string contentsPath = obj.ContentsPath;

        string legacyCodeSignaturePath = Path.Combine(contentsPath, "CodeResources");

        if (File.Exists(legacyCodeSignaturePath))
        {
            File.Delete(legacyCodeSignaturePath);
            removed |= SignatureComponent.LegacyCodeResourcesFile;
        }

        // Remove the resource seal (if there is one)
        string codeSignaturePath = Path.Combine(contentsPath, "_CodeSignature");

        if (Directory.Exists(codeSignaturePath))
        {
            string codeResourcesPath = Path.Combine(codeSignaturePath, "CodeResources");

            if (File.Exists(codeResourcesPath))
            {
                File.Delete(codeResourcesPath);
                removed |= SignatureComponent.CodeResourcesFile;
            }

            // If there are no more files in the directory. Delete it.
            if (Directory.GetFileSystemEntries(codeSignaturePath).Length == 0)
            {
                Directory.Delete(codeSignaturePath);
                removed |= SignatureComponent.CodeSignatureFolder;
            }
        }

        using FileAllocation allocation = new FileAllocation(obj.BundleExecutablePath);
        ReadOnlySpan<byte> executable = allocation.GetReadOnlySpan();
        MachObject[] objects = MachObjectHelper.GetMachObjects(executable);
        IFormatHandler machHandler = new MachObjectFormatHandler();
        bool hasSignature = false;

        foreach (MachObject machObject in objects)
        {
            if (machHandler.GetContext(machObject.GetSpan(executable)).IsSigned)
            {
                hasSignature = true;
                break;
            }
        }

        if (hasSignature)
        {
            RemoveMachSignatures(allocation, executable, objects, machHandler);
            removed |= SignatureComponent.MachObjectSignature;
        }

        return removed;
    }

    public bool HasValidSignature(IContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        AppBundleContext obj = (AppBundleContext)context;

        if (!obj.IsSigned)
            return false;

        // Apple's BundleDiskRep::validateFrameworkRoot: nothing in a framework's root is sealed, so only the expected symlinks may be there.
        if (!obj.HasValidFrameworkRoot())
            return false;

        // A CodeResources seal and every main-executable architecture are required for a complete bundle signature.
        if (!File.Exists(Path.Combine(obj.ContentsPath, "_CodeSignature", "CodeResources")))
            return false;

        // Check if the signature in the mach object is valid
        IFormatHandler handler = new MachObjectFormatHandler();

        using (FileAllocation allocation = new FileAllocation(obj.BundleExecutablePath))
        {
            ReadOnlySpan<byte> span = allocation.GetReadOnlySpan();

            MachObject[] objs = MachObjectHelper.GetMachObjects(span);

            foreach (MachObject machObject in objs)
            {
                ReadOnlySpan<byte> objSpan = machObject.GetSpan(span);
                IContext objContext = handler.GetContext(objSpan);

                if (!objContext.IsSigned)
                    return false;

                ReadOnlySpan<byte> signatureBytes = handler.ExtractSignature(objContext, objSpan);
                Debug.Assert(!signatureBytes.IsEmpty);

                // Extra sanity checks before delegating decoding to SignedCms
                if (AsnDecoder.TryReadEncodedValue(signatureBytes, AsnEncodingRules.BER, out Asn1Tag tag, out _, out _, out int bytesConsumed))
                {
                    if (!tag.HasSameClassAndValue(Asn1Tag.Sequence))
                        throw new InvalidDataException("The ASN.1 structure is invalid");

                    if (signatureBytes.Length != bytesConsumed)
                        throw new InvalidDataException("There is trailing data after the ASN.1 structure");
                }

                SignedCms signedCms = new SignedCms();
                signedCms.Decode(signatureBytes);

                try
                {
                    // FCS-001: Each bundle architecture must verify its detached CMS over its embedded CodeDirectory.
                    handler.CheckSignature(objContext, objSpan, signedCms);
                }
                catch (CryptographicException)
                {
                    return false;
                }

                if (!handler.ExtractHashFromSignedCms(signedCms, out byte[]? expectedDigest, out HashAlgorithmName hashAlgorithm))
                    return false;

                byte[] actualDigest = handler.ComputeHash(objContext, objSpan, hashAlgorithm);
                if (!expectedDigest.SequenceEqual(actualDigest))
                    return false;
            }
        }

        return VerifyResourceSeal(obj);
    }

    private static bool VerifyResourceSeal(AppBundleContext context)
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

        if (!AreRulesValid(rules2))
            return false;

        string contents = context.ContentsPath;
        HashSet<string> scanned = new HashSet<string>(StringComparer.Ordinal);

        foreach (SealEntry entry in EnumerateSealableEntries(context, rules2))
        {
            string relativePath = entry.RelativePath;
            RuleDecision rule = EvaluateRule(rules2, relativePath);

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
        if (!TryResolveBundleRelativePath(contentsRoot, relativePath, out string? fullPath))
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
            NestedCode? nested = TryResolveNestedCode(fullPath, Directory.Exists(fullPath));
            if (nested == null)
                return false;

            if (!dict.TryGetValue("requirement", out object? requirementObj) || requirementObj is not string requirement)
                return false;

            if (!ValidateExecutableCdHash(nested.ExecutablePath, cdHash, requirement))
                return false;

            // FCS-003: Nested bundles recurse; standalone nested Mach-O code must validate every architecture.
            return nested.IsBundle ? CodeSignProvider.FromBundle(nested.SealPath).HasValidSignature() : ValidateMachExecutable(nested.ExecutablePath);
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

        if (dict.TryGetValue("hash2", out object? hash2Obj) && hash2Obj is byte[] hash2)
            return IsRegularFile(fullPath) && ValidateFileHash(fullPath, hash2, HashAlgorithmName.SHA256);

        return false;
    }

    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    [SuppressMessage("Security", "S4790:Using weak hashing algorithms is security-sensitive", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    private static bool ValidateFileHash(string fullPath, byte[] expectedHash, HashAlgorithmName algo)
    {
        if (!File.Exists(fullPath))
            return false;

        using FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] actual = algo == HashAlgorithmName.SHA256 ? SHA256.HashData(fs) : SHA1.HashData(fs);
        return expectedHash.SequenceEqual(actual);
    }

    private static bool ValidateExecutableCdHash(string executablePath, byte[] expectedCdHash, string expectedRequirementText)
    {
        IFormatHandler formatHandler = new MachObjectFormatHandler();

        using FileAllocation allocation = new FileAllocation(executablePath);
        ReadOnlySpan<byte> span = allocation.GetReadOnlySpan();

        MachObject[] objs = MachObjectHelper.GetMachObjects(span);

        if (objs.Length == 0)
            return ValidateNestedSlice(formatHandler, span, expectedCdHash, expectedRequirementText, out bool matchesCdHash) && matchesCdHash;

        bool anyCdHashMatch = false;

        for (int i = 0; i < objs.Length; i++)
        {
            ReadOnlySpan<byte> objSpan = objs[i].GetSpan(span);
            if (!ValidateNestedSlice(formatHandler, objSpan, expectedCdHash, expectedRequirementText, out bool matchesCdHash))
                return false;
            anyCdHashMatch |= matchesCdHash;
        }

        return anyCdHashMatch;
    }

    private static bool ValidateNestedSlice(IFormatHandler handler, ReadOnlySpan<byte> objSpan, byte[] expectedCdHash, string expectedRequirementText, out bool matchesCdHash)
    {
        matchesCdHash = false;
        IContext machContext = handler.GetContext(objSpan);

        if (!machContext.IsSigned)
            return false;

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

        ReadOnlySpan<byte> cdHash = digest.Length > 20 ? digest.AsSpan(0, 20) : digest;
        matchesCdHash = cdHash.SequenceEqual(expectedCdHash);
        return true;
    }

    private static bool ValidateMachExecutable(string executablePath)
    {
        using FileAllocation allocation = new FileAllocation(executablePath);
        return ValidateMachData(allocation.GetReadOnlySpan());
    }

    private static bool ValidateMachData(ReadOnlySpan<byte> span)
    {
        IFormatHandler handler = new MachObjectFormatHandler();

        MachObject[] objs = MachObjectHelper.GetMachObjects(span);

        if (objs.Length == 0)
            return ValidateSlice(handler, span);

        foreach (MachObject machObject in objs)
        {
            ReadOnlySpan<byte> objSpan = machObject.GetSpan(span);
            if (!ValidateSlice(handler, objSpan))
                return false;
        }

        return true;

        static bool ValidateSlice(IFormatHandler handler, ReadOnlySpan<byte> objSpan)
        {
            IContext machContext = handler.GetContext(objSpan);

            if (!machContext.IsSigned)
                return false;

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

            if (!handler.ExtractHashFromSignedCms(signedCms, out byte[]? expectedDigest, out HashAlgorithmName algo))
                return false;

            byte[] actualDigest = handler.ComputeHash(machContext, objSpan, algo);
            return expectedDigest.SequenceEqual(actualDigest);
        }
    }

    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    [SuppressMessage("Security", "S4790:Using weak hashing algorithms is security-sensitive", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    private static Dictionary<string, object> BuildPList(AppBundleContext obj, X509Certificate2 certificate)
    {
        Dictionary<string, object> files = new Dictionary<string, object>(StringComparer.Ordinal);
        Dictionary<string, object> files2 = new Dictionary<string, object>(StringComparer.Ordinal);
        Dictionary<string, object> rules = BuildRules(obj.IsShallow);
        Dictionary<string, object> rules2 = BuildRules2(obj.IsShallow);

        foreach (SealEntry sealEntry in EnumerateSealableEntries(obj, rules2))
        {
            string relative = sealEntry.RelativePath;
            string entry = sealEntry.FullPath;
            RuleDecision rule = EvaluateRule(rules2, relative);
            if (!rule.Matched || rule.Omit)
                continue;

            if (sealEntry.NestedCode != null)
            {
                NestedCode nested = sealEntry.NestedCode;
                Requirements nestedRequirement = certificate.IsAppleDeveloperCertificate()
                    ? Requirements.CreateAppleDevDefault(nested.Identifier, certificate)
                    : Requirements.CreateDefault(nested.Identifier, certificate);

                Dictionary<string, object> nestedValue = new Dictionary<string, object>(StringComparer.Ordinal) { { "cdhash", GetExecutableCdHash(nested.ExecutablePath) } };

                if (rule.Optional)
                    nestedValue.Add("optional", true);

                // FCS-002/FCS-003: This text corresponds byte-for-byte to the designated requirement retained or generated for nested code.
                nestedValue.Add("requirement", nestedRequirement.GetDesignatedRequirementText());

                files2.Add(relative, nestedValue);
                continue;
            }

            FileAttributes attrs = File.GetAttributes(entry);
            bool isDir = (attrs & FileAttributes.Directory) != FileAttributes.None;
            bool isReparse = (attrs & FileAttributes.ReparsePoint) != FileAttributes.None;
            Dictionary<string, object> files2Value = new Dictionary<string, object>(2, StringComparer.Ordinal);

            if (isReparse)
            {
                FileSystemInfo fsi = isDir ? new DirectoryInfo(entry) : new FileInfo(entry);
                files2Value.Add("symlink", fsi.LinkTarget ?? throw new InvalidDataException($"Unable to resolve symlink target for '{relative}'."));
            }
            else
            {
                using FileStream fs = File.OpenRead(entry);
                files2Value.Add("hash2", SHA256.HashData(fs));

                // The legacy seal covers the files its own rules include: Resources and version.plist, or everything in a shallow bundle.
                RuleDecision legacyRule = EvaluateRule(rules, relative);
                if (legacyRule.Matched && !legacyRule.Omit)
                {
                    fs.Position = 0;
                    byte[] legacyHash = SHA1.HashData(fs);

                    // Apple's signer writes the plain hash, or {hash, optional} when the legacy rule has flags.
                    files.Add(relative, legacyRule.Optional ? new Dictionary<string, object>(StringComparer.Ordinal) { { "hash", legacyHash }, { "optional", true } } : legacyHash);
                }
            }

            // Apple's signer marks resources matched by an optional rule, so the verifier accepts them being absent.
            if (rule.Optional)
                files2Value.Add("optional", true);

            files2.Add(relative, files2Value);
        }

        // FCS-002: A v2 CodeResources envelope carries both legacy and modern seals plus their evaluation rules.
        return new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { "files", files },
            { "files2", files2 },
            { "rules", rules },
            { "rules2", rules2 }
        };
    }

    private static void SignNestedCode(AppBundleContext context, SignOptions signOptions, Dictionary<string, object> rules2, string? teamId, MachObjectSigningFlags signingFlags)
    {
        foreach (NestedCode nested in EnumerateSealableEntries(context, rules2).Select(entry => entry.NestedCode).OfType<NestedCode>())
        {
            if (!PathHelper.IsPhysicalPathWithin(nested.ExecutablePath, context.BundlePath))
                throw new InvalidDataException($"Nested executable '{nested.ExecutablePath}' resolves outside the bundle.");

            if (!nested.IsBundle)
            {
                SignMachExecutable(nested, signOptions, teamId, signingFlags);
                continue;
            }

            CodeSignBundleProvider provider = CodeSignProvider.FromBundle(nested.SealPath);
            AppBundleContext nestedContext = AppBundleContext.Create(nested.SealPath);

            if (nestedContext.IsSigned)
                provider.RemoveSignature();

            BundleSignature signature = provider.CreateSignature(signOptions, new AppBundleOptions { TeamId = teamId, SigningFlags = signingFlags });
            provider.WriteSignature(signature);
        }
    }

    private static void SignMachExecutable(NestedCode nested, SignOptions signOptions, string? teamId, MachObjectSigningFlags signingFlags)
    {
        IFormatHandler handler = new MachObjectFormatHandler();
        using FileAllocation allocation = new FileAllocation(nested.ExecutablePath);
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();
        MachObject[] machObjects = MachObjectHelper.GetMachObjects(data);
        bool anySigned = false;

        foreach (MachObject machObject in machObjects)
        {
            bool isSigned = handler.GetContext(machObject.GetSpan(data)).IsSigned;
            anySigned |= isSigned;
        }

        Requirements requirements = CreateRequirements(nested.Identifier, signOptions.Certificate);
        byte[] requirementBytes = requirements.ToArray();

        if (anySigned)
        {
            // Parent re-signing also re-signs nested code, propagating its requested identity and flags.
            RemoveMachSignatures(allocation, data, machObjects, handler);
            data = allocation.GetSpan();
            machObjects = MachObjectHelper.GetMachObjects(data);
        }

        Signature[] signatures = new Signature[machObjects.Length];

        for (int i = 0; i < machObjects.Length; i++)
        {
            ReadOnlySpan<byte> slice = machObjects[i].GetSpan(data);
            MachOContext machContext = (MachOContext)handler.GetContext(slice);
            signatures[i] = MachObjectFormatHandler.CreateSignature(machContext, slice, signOptions, nested.Identifier, teamId, MachObjectFormatHandler.GetCodeDirectoryFlags(signingFlags), ExecSegFlags.MainBinary, requirementBytes, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty, null);
        }

        MachObjectSignatureHelper.WriteSignatures(allocation, machObjects, signatures);
    }

    private static Requirements CreateRequirements(string identifier, X509Certificate2 certificate) => certificate.IsAppleDeveloperCertificate()
        ? Requirements.CreateAppleDevDefault(identifier, certificate)
        : Requirements.CreateDefault(identifier, certificate);

    private static void RemoveMachSignatures(FileAllocation allocation, ReadOnlySpan<byte> data, MachObject[] machObjects, IFormatHandler handler)
    {
        MachMagic magic = (MachMagic)ReadUInt32BigEndian(data);

        if (magic is not (MachMagic.FatMagicBE or MachMagic.FatMagicLE or MachMagic.FatMagic64BE or MachMagic.FatMagic64LE))
        {
            Span<byte> slice = allocation.GetSpan();
            IContext context = handler.GetContext(slice);

            if (context.IsSigned)
            {
                long delta = handler.RemoveSignature(context, slice);
                allocation.SetLength(checked((uint)(slice.Length - delta)));
            }

            return;
        }

        MachObjectSignatureHelper.RemoveSignatures(allocation, machObjects);
    }

    private static void RemoveMachSignatures(string executablePath)
    {
        using FileAllocation allocation = new FileAllocation(executablePath);
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();
        RemoveMachSignatures(allocation, data, MachObjectHelper.GetMachObjects(data), new MachObjectFormatHandler());
    }

    private static NestedCode? TryResolveNestedCode(string path, bool isDirectory)
    {
        if (!isDirectory)
            return IsMachObjectFile(path) ? new NestedCode(path, path, Path.GetFileName(path), false) : null;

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

    private static IEnumerable<SealEntry> EnumerateSealableEntries(AppBundleContext context, Dictionary<string, object> rules2)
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
                RuleDecision rule = EvaluateRule(rules2, relative);

                // Bundles (including frameworks) in nested locations carry their own seal. Other directories are traversed so this bundle seals their contents.
                NestedCode? nested = !isReparse && rule.Nested ? TryResolveNestedCode(entry, isDirectory) : null;

                if (nested != null || !isDirectory || isReparse)
                    yield return new SealEntry(relative, entry, nested);
                else
                    directories.Push(entry);
            }
        }
    }

    private static bool VerifySpecialSlots(AppBundleContext context, byte[] codeResources, byte[] infoPlist)
    {
        IFormatHandler handler = new MachObjectFormatHandler();
        using FileAllocation allocation = new FileAllocation(context.BundleExecutablePath);
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();

        foreach (MachObject machObject in MachObjectHelper.GetMachObjects(data))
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

    private static byte[] GetExecutableCdHash(string executablePath)
    {
        IFormatHandler handler = new MachObjectFormatHandler();
        using FileAllocation allocation = new FileAllocation(executablePath);
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();
        MachObject machObject = MachObjectHelper.GetMachObjects(data)[0];
        ReadOnlySpan<byte> slice = machObject.GetSpan(data);
        IContext machContext = handler.GetContext(slice);
        SignedCms cms = new SignedCms();
        cms.Decode(handler.ExtractSignature(machContext, slice));

        if (!handler.ExtractHashFromSignedCms(cms, out byte[]? digest, out _))
            throw new InvalidDataException("The nested bundle CMS does not contain a CodeDirectory hash.");

        return digest.AsSpan(0, Math.Min(20, digest.Length)).ToArray();
    }

    // Apple's BundleDiskRep::defaultResourceRules. A shallow bundle has no separate Resources directory and no nested code locations.
    private static Dictionary<string, object> BuildRules(bool shallow) => shallow
        ? new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^version\.plist$", true },
            { @"^.*", true },
            { @"^.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^.*\.lproj/locversion\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } }
        }
        : new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^Resources/", true },
            { @"^Resources/.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Resources/.*\.lproj/locversion\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } },
            { @"^Resources/Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^version\.plist$", true }
        };

    private static Dictionary<string, object> BuildRules2(bool shallow) => shallow
        ? new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^.*", true },
            { @".*\.dSYM($|/)", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 11.0 } } },
            { @"^(.*/)?\.DS_Store$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 2000.0 } } },
            { @"^Info\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^version\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^embedded\.provisionprofile$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^PkgInfo$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^.*\.lproj/locversion\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } }
        }
        : new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^.*", true },
            { @".*\.dSYM($|/)", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 11.0 } } },
            { @"^(.*/)?\.DS_Store$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 2000.0 } } },
            { @"^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/", new Dictionary<string, object>(StringComparer.Ordinal) { { "nested", true }, { "weight", 10.0 } } },
            { @"^[^/]+$", new Dictionary<string, object>(StringComparer.Ordinal) { { "nested", true }, { "weight", 10.0 } } },
            { @"^embedded\.provisionprofile$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^Info\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^PkgInfo$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^Resources/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^Resources/.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Resources/.*\.lproj/locversion\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } },
            { @"^Resources/Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^version\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } }
        };

    // Mirrors Apple's ResourceBuilder::addRule and findRule: true includes and false omits, a missing weight is 1, a strictly greater weight wins
    // (so the first match wins a tie), and a path that matches no rule is not part of the seal.
    private static RuleDecision EvaluateRule(Dictionary<string, object> rules, string relativePath)
    {
        RuleDecision result = default;
        double selectedWeight = double.NegativeInfinity;

        foreach ((string pattern, object value) in rules)
        {
            bool matches;

            try
            {
                matches = Regex.IsMatch(relativePath, pattern, RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, RegexTimeout);
            }
            catch (ArgumentException ex)
            {
                throw new InvalidDataException($"The resource rule '{pattern}' is not a valid regular expression.", ex);
            }

            if (!matches)
                continue;

            RuleDecision decision;
            double weight = 1;

            if (value is bool include)
                decision = new RuleDecision(true, !include, false, false);
            else if (value is Dictionary<string, object> options)
            {
                if (options.TryGetValue("weight", out object? weightValue))
                    weight = Convert.ToDouble(weightValue, CultureInfo.InvariantCulture);

                decision = new RuleDecision(true, options.TryGetValue("omit", out object? omit) && omit is true, options.TryGetValue("nested", out object? nested) && nested is true, options.TryGetValue("optional", out object? optional) && optional is true);
            }
            else
                throw new InvalidDataException($"The resource rule '{pattern}' must be a boolean or a dictionary.");

            if (weight <= selectedWeight)
                continue;

            selectedWeight = weight;
            result = decision;
        }

        return result;
    }

    // Apple rejects resource rules that are not a regular expression mapped to a boolean or a dictionary (errSecCSResourceRulesInvalid).
    private static bool AreRulesValid(Dictionary<string, object> rules)
    {
        foreach ((string pattern, object value) in rules)
        {
            if (value is not (bool or Dictionary<string, object>))
                return false;

            if (value is Dictionary<string, object> options && options.TryGetValue("weight", out object? weight) && weight is not (long or double))
                return false;

            try
            {
                _ = new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, RegexTimeout);
            }
            catch (ArgumentException)
            {
                return false;
            }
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

    private static bool TryResolveBundleRelativePath(string root, string relativePath, [NotNullWhen(true)]out string? fullPath)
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

    private static byte[] SerializePList(Dictionary<string, object> pList)
    {
        using MemoryStream stream = new MemoryStream();
        PListSerializer.Serialize(pList, stream);
        return stream.ToArray();
    }

    private static string NormalizeRelativePath(string path) => path.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');

    private readonly record struct RuleDecision(bool Matched, bool Omit, bool Nested, bool Optional);

    private sealed record NestedCode(string SealPath, string ExecutablePath, string Identifier, bool IsBundle);

    private sealed record SealEntry(string RelativePath, string FullPath, NestedCode? NestedCode);

    private sealed class AppBundleInfo
    {
        internal required Dictionary<string, object> CodeResources { get; init; }
        internal required byte[] CodeResourcesBytes { get; init; }
    }
}