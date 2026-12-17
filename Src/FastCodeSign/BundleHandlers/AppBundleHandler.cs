using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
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
    public IContext GetContext(string path) => AppBundleContext.Create(path);

    public bool IsBundlePath(string path) => AppBundleContext.IsBundlePath(path);

    public BundleSignature CreateSignature(IContext context, SignOptions signOptions, IBundleOptions? bundleOptions = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(signOptions);

        AppBundleContext obj = (AppBundleContext)context;
        AppBundleOptions opt = bundleOptions == null ? new AppBundleOptions() : (AppBundleOptions)bundleOptions;

        BundlePlan plan = PrepareBundle(obj, signOptions, opt);
        return new BundleSignature(plan.Slices, plan);
    }

    private static BundlePlan PrepareBundle(AppBundleContext obj, SignOptions signOptions, AppBundleOptions opt)
    {
        // Like codesign, refuse to sign a bundle whose root holds content that the seal would not cover (errSecCSUnsealedAppRoot, errSecCSUnsealedFrameworkRoot).
        if (!obj.HasValidRoot())
            throw new InvalidDataException($"Unsealed contents are present in the root directory of the bundle '{obj.BundlePath}'.");

        PreservedMetadata?[] preserved = ReadPreserved(obj.BundleExecutablePath, opt.PreserveMetadata);
        string identifier = opt.Identifier ?? PreservedIdentifier(preserved) ?? CodeIdentifier.Implicit(obj.Identifier, opt.IdentifierPrefix, signOptions.Certificate == null, obj.BundleExecutablePath);
        MachSigningInputs inputs = CreateInputs(signOptions, identifier, opt);
        Dictionary<string, object> signingRules2 = opt.ResourcesPropertyList?.TryGetValue("rules2", out object? customRules) == true && customRules is Dictionary<string, object> customRules2 ? customRules2 : ResourceRules.BuildRules2(obj.IsShallow);
        SealEntry[] entries = BundleContents.Scan(obj, new ResourceRules(signingRules2)).ToArray();

        // FCS-002: Nested code is signed before the parent envelope captures its CodeDirectory hash.
        Dictionary<string, SigningPlan> children = PrepareNestedCode(obj, signOptions, entries, NestedOptions(opt, inputs.TeamId));

        // The seal hashes every file with each of the main executable's CodeDirectory hashes, as codesign does
        Dictionary<string, object> pList = opt.ResourcesPropertyList ?? BuildPList(obj, GetHashAlgorithms(obj.BundleExecutablePath, signOptions), children, entries, signingRules2);
        byte[] resourcesBytes = PListSerializer.Serialize(pList);

        Dictionary<string, object>? propertyList = opt.InfoPropertyList;
        byte[] infoBytes = File.ReadAllBytes(obj.InfoPlistPath);
        if (propertyList != null && !PListSerializer.Serialize(propertyList).AsSpan().SequenceEqual(infoBytes))
            throw new InvalidOperationException("InfoPropertyList must serialize to the exact on-disk Info.plist bytes.");

        inputs = inputs with { Resources = resourcesBytes, Info = infoBytes };
        Signature[] slices = PrepareSlices(obj.BundleExecutablePath, signOptions, inputs, opt, preserved);
        (byte[] cdHash, string requirement) = Seal(obj.BundleExecutablePath, slices, signOptions, identifier);
        return new BundlePlan(slices, cdHash, requirement, resourcesBytes, children);
    }

    void IBundleHandler.WriteSignature(IContext context, BundleSignature signature)
    {
        AppBundleContext obj = (AppBundleContext)context;
        BundlePlan plan = (BundlePlan)signature.BundleInfo!;
        WriteBundle(obj, plan);
    }

    private void WriteBundle(AppBundleContext bundle, BundlePlan plan)
    {
        foreach ((string relative, SigningPlan child) in plan.Children)
        {
            if (!BundleContents.TryResolveBundleRelativePath(bundle.ContentsPath, relative, out string? path) ||
                !PathHelper.IsPhysicalPathWithin(path, bundle.BundlePath) || PathHelper.IsReparsePoint(path))
                throw new InvalidDataException($"Invalid nested code path '{relative}'.");

            if (child is BundlePlan nested)
                WriteBundle(AppBundleContext.Create(path), nested);
            else if (child.Slices.Length != 0)
                WriteSlices(path, child.Slices);
        }

        if (bundle.IsSigned)
            RemoveSignature(bundle);

        string directory = Path.Combine(bundle.ContentsPath, "_CodeSignature");
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(Path.Combine(directory, "CodeResources"), plan.Resources);
        WriteSlices(bundle.BundleExecutablePath, plan.Slices);
    }

    private static void WriteSlices(string path, Signature[] signatures)
    {
        using FileAllocation file = new FileAllocation(path);
        RemoveExistingSignatures(file);
        MachObjectSignatureHelper.WriteSignatures(file, MachObjectHelper.GetMachObjects(file.GetReadOnlySpan()), signatures);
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
        if (RemoveExistingSignatures(allocation))
            removed |= SignatureComponent.MachObjectSignature;

        return removed;
    }

    public bool HasValidSignature(IContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        AppBundleContext obj = (AppBundleContext)context;

        if (!obj.IsSigned)
            return false;

        // Apple's BundleDiskRep::strictValidate and validateFrameworkRoot: nothing beside Contents, or in a framework's root, is sealed.
        if (!obj.HasValidRoot())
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

                if (MachObjectFormatHandler.IsAdHoc((MachOContext)objContext, objSpan))
                {
                    try
                    {
                        MachObjectFormatHandler.VerifyAdHoc((MachOContext)objContext, objSpan);
                        continue;
                    }
                    catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException)
                    {
                        return false;
                    }
                }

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

        return ResourceSealVerifier.Verify(obj);
    }

    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    [SuppressMessage("Security", "S4790:Using weak hashing algorithms is security-sensitive", Justification = "The legacy CodeResources 'files' seal is defined by Apple to use SHA-1.")]
    private static Dictionary<string, object> BuildPList(AppBundleContext obj, IReadOnlyList<HashAlgorithmName> hashAlgorithms, Dictionary<string, SigningPlan> children, SealEntry[] entries, Dictionary<string, object> rules2)
    {
        Dictionary<string, object> files = new Dictionary<string, object>(StringComparer.Ordinal);
        Dictionary<string, object> files2 = new Dictionary<string, object>(StringComparer.Ordinal);
        Dictionary<string, object> rules = ResourceRules.BuildRules(obj.IsShallow);
        ResourceRules legacy = new ResourceRules(rules);

        foreach (SealEntry sealEntry in entries)
        {
            string relative = sealEntry.RelativePath;
            string entry = sealEntry.FullPath;
            RuleDecision rule = sealEntry.Rule;
            if (!rule.Matched || rule.Omit)
                continue;

            if (sealEntry.NestedCode != null)
            {
                // Like codesign, name nested code by the hash of its strongest CodeDirectory
                SigningPlan child = children[relative];
                Dictionary<string, object> nestedValue = new Dictionary<string, object>(StringComparer.Ordinal) { { "cdhash", child.CdHash } };

                if (rule.Optional)
                    nestedValue.Add("optional", true);

                // FCS-002/FCS-003: This text corresponds byte-for-byte to the designated requirement retained or generated for nested code.
                nestedValue.Add("requirement", child.Requirement);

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

                foreach (HashAlgorithmName algorithm in hashAlgorithms)
                {
                    fs.Position = 0;
                    files2Value.Add(ResourceSealVerifier.HashKey(algorithm), CryptographicOperations.HashData(algorithm, fs));
                }

                // The legacy seal covers the files its own rules include: Resources and version.plist, or everything in a shallow bundle.
                RuleDecision legacyRule = legacy.Evaluate(relative);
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

    private static Dictionary<string, SigningPlan> PrepareNestedCode(AppBundleContext context, SignOptions signOptions, SealEntry[] entries, AppBundleOptions options)
    {
        Dictionary<string, SigningPlan> children = new Dictionary<string, SigningPlan>(StringComparer.Ordinal);
        foreach (SealEntry entry in entries)
        {
            if (entry.NestedCode is not NestedCode nested)
                continue;

            if (!PathHelper.IsPhysicalPathWithin(nested.ExecutablePath, context.BundlePath))
                throw new InvalidDataException($"Nested executable '{nested.ExecutablePath}' resolves outside the bundle.");

            if (!options.SignNestedCode)
            {
                (byte[] cdHash, string requirement) = NestedCodeSeal.Read(nested.ExecutablePath);
                children.Add(entry.RelativePath, new SigningPlan([], cdHash, requirement));
            }
            else if (nested.IsBundle)
            {
                children.Add(entry.RelativePath, PrepareBundle(AppBundleContext.Create(nested.SealPath), signOptions, options));
            }
            else
            {
                PreservedMetadata?[] preserved = ReadPreserved(nested.ExecutablePath, options.PreserveMetadata);
                string identifier = options.Identifier ?? PreservedIdentifier(preserved) ?? CodeIdentifier.Implicit(nested.Identifier, options.IdentifierPrefix, signOptions.Certificate == null, nested.ExecutablePath);
                MachSigningInputs inputs = CreateInputs(signOptions, identifier, options);
                Signature[] slices = PrepareSlices(nested.ExecutablePath, signOptions, inputs, options, preserved);
                (byte[] cdHash, string requirement) = Seal(nested.ExecutablePath, slices, signOptions, identifier);
                children.Add(entry.RelativePath, new SigningPlan(slices, cdHash, requirement));
            }
        }

        return children;
    }

    /// <summary>codesign --deep signs nested code with the options of the bundle, but with its own entitlements, requirements and seal.</summary>
    private static AppBundleOptions NestedOptions(AppBundleOptions options, string? teamId) => new AppBundleOptions
    {
        TeamId = teamId,
        SigningFlags = options.SigningFlags,
        SignNestedCode = options.SignNestedCode,
        PreserveMetadata = options.PreserveMetadata,
        RuntimeVersion = options.RuntimeVersion,
        Identifier = options.Identifier,
        IdentifierPrefix = options.IdentifierPrefix,
        LaunchConstraintSelf = options.LaunchConstraintSelf,
        LaunchConstraintParent = options.LaunchConstraintParent,
        LaunchConstraintResponsible = options.LaunchConstraintResponsible,
        LibraryConstraint = options.LibraryConstraint,
        PageSize = options.PageSize
    };

    private static MachSigningInputs CreateInputs(SignOptions signOptions, string identifier, AppBundleOptions options) => new MachSigningInputs(signOptions, identifier, options.TeamId, options.SigningFlags, options.Requirements, options.Entitlements)
    {
        RuntimeVersion = options.RuntimeVersion == null ? 0 : MachSigningInputs.EncodeRuntimeVersion(options.RuntimeVersion),
        LaunchConstraintSelf = options.LaunchConstraintSelf,
        LaunchConstraintParent = options.LaunchConstraintParent,
        LaunchConstraintResponsible = options.LaunchConstraintResponsible,
        LibraryConstraint = options.LibraryConstraint,
        PageSize = options.PageSize,
        ForceLibraryEntitlements = options.ForceLibraryEntitlements
    };

    private static HashAlgorithmName[] GetHashAlgorithms(string path, SignOptions options)
    {
        using FileAllocation file = new FileAllocation(path);
        ReadOnlySpan<byte> data = file.GetReadOnlySpan();
        MachObject[] objects = MachObjectHelper.GetMachObjects(data);
        MachOContext[] contexts = new MachOContext[objects.Length];
        for (int i = 0; i < objects.Length; i++)
            contexts[i] = MachOContext.Create(objects[i].GetSpan(data));

        return CodeDirectoryBuilder.ChooseHashAlgorithms(options, contexts);
    }

    /// <summary>What each slice keeps from its signature (codesign --preserve-metadata), read before the signature is removed.</summary>
    private static PreservedMetadata?[] ReadPreserved(string path, MachObjectPreserveMetadata what)
    {
        if (what == MachObjectPreserveMetadata.None)
            return [];

        using FileAllocation file = new FileAllocation(path);
        ReadOnlySpan<byte> data = file.GetReadOnlySpan();
        MachObject[] objects = MachObjectHelper.GetMachObjects(data);
        PreservedMetadata?[] preserved = new PreservedMetadata?[objects.Length];
        for (int i = 0; i < objects.Length; i++)
            preserved[i] = PreservedMetadata.Read(objects[i].GetSpan(data), what);

        return preserved;
    }

    private static string? PreservedIdentifier(PreservedMetadata?[] preserved) => preserved.FirstOrDefault(static x => x?.Identifier != null)?.Identifier;

    private static Signature[] PrepareSlices(string path, SignOptions options, MachSigningInputs inputs, AppBundleOptions bundleOptions, PreservedMetadata?[] preserved)
    {
        using FileAllocation file = new FileAllocation(path);
        ReadOnlySpan<byte> data = file.GetReadOnlySpan();
        MachObject[] objects = MachObjectHelper.GetMachObjects(data);
        if (HasSignedSlice(data, objects))
        {
            // Re-sign nested code against the exact unsigned layout without touching the source.
            MemoryAllocation copy = new MemoryAllocation(data.ToArray());
            RemoveExistingSignatures(copy);
            data = copy.GetSpan();
            objects = MachObjectHelper.GetMachObjects(data);
        }

        MachOContext[] contexts = new MachOContext[objects.Length];
        for (int i = 0; i < objects.Length; i++)
            contexts[i] = MachOContext.Create(objects[i].GetSpan(data));

        // codesign chooses the CodeDirectory hashes for all architectures of a file together
        IReadOnlyList<HashAlgorithmName> hashAlgorithms = CodeDirectoryBuilder.ChooseHashAlgorithms(options, contexts);
        Signature[] signatures = new Signature[objects.Length];
        for (int i = 0; i < objects.Length; i++)
        {
            MachSigningInputs sliceInputs = i < preserved.Length && preserved[i] is PreservedMetadata kept
                ? kept.Apply(inputs, bundleOptions.Entitlements != null, bundleOptions.Requirements != null, bundleOptions.SigningFlags != MachObjectSigningFlags.None, bundleOptions.RuntimeVersion != null)
                : inputs;
            signatures[i] = MachObjectFormatHandler.CreateSignature(contexts[i], objects[i].GetSpan(data), options, sliceInputs, null, hashAlgorithms);
        }

        return signatures;
    }

    private static bool HasSignedSlice(ReadOnlySpan<byte> data, MachObject[] objects)
    {
        foreach (MachObject obj in objects)
        {
            if (MachOContext.Create(obj.GetSpan(data)).IsSigned)
                return true;
        }

        return false;
    }

    private static bool RemoveExistingSignatures(IAllocation allocation)
    {
        ReadOnlySpan<byte> data = allocation.GetReadOnlySpan();
        MachObject[] objects = MachObjectHelper.GetMachObjects(data);
        if (!HasSignedSlice(data, objects))
            return false;

        MachMagic magic = (MachMagic)ReadUInt32BigEndian(data);
        if (magic is MachMagic.FatMagicBE or MachMagic.FatMagicLE or MachMagic.FatMagic64BE or MachMagic.FatMagic64LE)
            MachObjectSignatureHelper.RemoveSignatures(allocation, objects);
        else
        {
            IFormatHandler handler = new MachObjectFormatHandler();
            handler.RemoveSignature(handler.GetContext(data), allocation);
        }

        return true;
    }

    /// <summary>Code to sign, with no slices for nested code that is sealed as it is, and the CDHash and requirement a parent seal names it by.</summary>
    private record SigningPlan(Signature[] Slices, byte[] CdHash, string Requirement);

    private sealed record BundlePlan(Signature[] Slices, byte[] CdHash, string Requirement, byte[] Resources, Dictionary<string, SigningPlan> Children) : SigningPlan(Slices, CdHash, Requirement);

    /// <summary>
    /// How a parent seal names code signed here: by the CDHash of its host slice, and by its designated requirement, which for ad hoc code is any of the CDHashes of
    /// all its slices.
    /// </summary>
    private static (byte[] CdHash, string Requirement) Seal(string path, Signature[] slices, SignOptions signOptions, string identifier)
    {
        int[] order;
        using (FileAllocation file = new FileAllocation(path))
            order = NestedCodeSeal.SliceOrder(file.GetReadOnlySpan());

        CodeDirectoryBuilder.MachObjectInfo[] infos = [.. order.Select(i => (CodeDirectoryBuilder.MachObjectInfo)slices[i].SignatureInfo!)];
        // An explicit designated requirement, given or kept, is the one the seal names
        string requirement = Requirements.TryGetDesignatedRequirementText(infos[0].Blobs[CsSlot.Requirements].Span)
                             ?? (signOptions.Certificate == null
                                 ? NestedCodeSeal.AdHocRequirement(infos.SelectMany(x => x.CdHashes))
                                 : MachSigningInputs.DefaultRequirements(identifier, signOptions).GetDesignatedRequirementText());

        return (infos[0].CdHash, requirement);
    }
}