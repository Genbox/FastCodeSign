using System.Globalization;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Signs and verifies Mach-O files with codesign and with FastCodeSign.</summary>
[SupportedOSPlatform("macos")]
internal static class MacSigners
{
    internal static byte[] SignWithCodesign(byte[] input, MachCase tc)
    {
        string path = Path.Combine(Path.GetDirectoryName(Workspace.NewFile(""))!, tc.FileName);
        File.WriteAllBytes(path, input);

        try
        {
            List<string> args = [.. tc.AdHoc ? (string[])["--sign", "-"] : ["--sign", MacKeychain.GetIdentity(tc.Key), "--keychain", MacKeychain.KeychainPath], tc.Timestamp ? $"--timestamp={TimestampAuthority.Instance.Url}" : "--timestamp=none", "--force"];

            if (tc.Identifier != null)
                args.AddRange(["--identifier", tc.Identifier]);

            if (tc.Prefix != null)
                args.Add("--prefix=" + tc.Prefix);

            if (tc.Timestamp)
                MacKeychain.TrustTimestampAuthority();

            if (!tc.DefaultDigest)
                args.Add($"--digest-algorithm={DigestName(tc.Hash)}");

            if (tc.Requirement != null)
                args.Add("-r=" + tc.Requirement.Text);

            string options = OptionNames(tc.Runtime ? tc.Flags | MachObjectSigningFlags.HardenedRuntime : tc.Flags);
            if (options.Length != 0)
                args.Add("--options=" + options);

            if (tc.RuntimeVersion != null)
                args.Add("--runtime-version=" + tc.RuntimeVersion);

            if (tc.Constraints != null)
                args.AddRange(Constraint.CodesignArguments(tc.Constraints, Path.GetDirectoryName(path)!));

            if (tc.Preserve != MachObjectPreserveMetadata.None)
                args.Add("--preserve-metadata=" + PreserveNames(tc.Preserve));

            if (tc.ForceLibraryEntitlements)
                args.Add("--force-library-entitlements");

            if (tc.PageSize != null)
                args.Add("--pagesize=" + tc.PageSize.Value.ToString(CultureInfo.InvariantCulture));

            if (tc.Entitlements != null)
            {
                string entitlements = Path.Combine(Path.GetDirectoryName(path)!, "entitlements.plist");
                File.WriteAllText(entitlements, EntitlementsPlist(tc.Entitlements));
                args.AddRange(["--entitlements", entitlements]);
            }

            args.Add(path);
            MacTools.RunChecked(MacTools.Codesign, [.. args]);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    internal static byte[] SignWithFastCodeSign(byte[] input, MachCase tc)
    {
        X509Certificate2 certificate = SigningKeys.Get(tc.Key);

        SignOptions options = new SignOptions
        {
            Certificate = tc.AdHoc ? null : certificate,
            AdditionalCertificates = SigningKeys.GetIntermediates(tc.Key),
            ExistingSignatureBehavior = ExistingSignatureBehavior.Replace,
            Timestamp = tc.Timestamp ? new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = HashAlgorithmName.SHA256 } : null
        };

        // Like codesign without --digest-algorithm, FastCodeSign chooses the CodeDirectories itself when the hash is not set
        if (!tc.DefaultDigest)
            options.HashAlgorithm = tc.Hash;

        Entitlements? entitlements = null;

        if (tc.Entitlements != null)
        {
            entitlements = new Entitlements();
            foreach (Entitlement entitlement in tc.Entitlements)
                entitlements.Add(entitlement.Key, entitlement.Value);
        }

        MachObjectFormatOptions format = new MachObjectFormatOptions
        {
            Identifier = tc.Identifier,
            IdentifierPrefix = tc.Prefix,
            SigningFlags = tc.Runtime ? tc.Flags | MachObjectSigningFlags.HardenedRuntime : tc.Flags,
            RuntimeVersion = ParseRuntimeVersion(tc.RuntimeVersion),
            LaunchConstraintSelf = Constraint.Get(tc.Constraints, ConstraintKind.Self),
            LaunchConstraintParent = Constraint.Get(tc.Constraints, ConstraintKind.Parent),
            LaunchConstraintResponsible = Constraint.Get(tc.Constraints, ConstraintKind.Responsible),
            LibraryConstraint = Constraint.Get(tc.Constraints, ConstraintKind.Library),
            PageSize = tc.PageSize ?? 4096,
            ForceLibraryEntitlements = tc.ForceLibraryEntitlements,
            PreserveMetadata = tc.Preserve,
            Entitlements = entitlements,
            Requirements = tc.Requirement?.Build()
        };

        return CodeSign.SignData(input.ToArray(), options, format, tc.FileName, true).ToArray();
    }

    /// <summary>codesign --verify --strict on every architecture, which also checks the designated requirement.</summary>
    internal static bool CodesignAccepts(byte[] data, out string output)
    {
        string path = Workspace.NewFile("");
        File.WriteAllBytes(path, data);

        try
        {
            (int exitCode, output) = MacTools.Run(MacTools.Codesign, "--verify", "--strict", "--all-architectures", "-vvvv", path);
            output = output.Replace(path, "file", StringComparison.Ordinal);
            return exitCode == 0;
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>Verifies with the signer's root trusted. With <paramref name="timestamped" />, the harness's timestamp authority is trusted too.</summary>
    internal static CodeSignVerificationResult VerifyWithFastCodeSign(byte[] data, X509Certificate2 certificate, bool timestamped = false)
    {
        CodeSignVerificationOptions options = new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = timestamped ? [SigningKeys.GetRoot(certificate), TimestampAuthority.Instance.Certificate] : [SigningKeys.GetRoot(certificate)],
            RevocationMode = X509RevocationMode.NoCheck
        };

        return CodeSignProvider.FromData(data.ToArray(), null, "file", true).VerifySignature(options);
    }

    /// <summary>codesign takes a version of one part, which <see cref="Version" /> does not.</summary>
    private static Version? ParseRuntimeVersion(string? text)
    {
        if (text == null)
            return null;

        return Version.Parse(text.Contains('.', StringComparison.Ordinal) ? text : text + ".0");
    }

    /// <summary>The flags as codesign's -o names them.</summary>
    internal static string OptionNames(MachObjectSigningFlags flags)
    {
        List<string> names = [];
        if (flags.HasFlag(MachObjectSigningFlags.Kill))
            names.Add("kill");

        if (flags.HasFlag(MachObjectSigningFlags.Hard))
            names.Add("hard");

        if (flags.HasFlag(MachObjectSigningFlags.Host))
            names.Add("host");

        if (flags.HasFlag(MachObjectSigningFlags.Expires))
            names.Add("expires");

        if (flags.HasFlag(MachObjectSigningFlags.LibraryValidation))
            names.Add("library");

        if (flags.HasFlag(MachObjectSigningFlags.HardenedRuntime))
            names.Add("runtime");

        return string.Join(',', names);
    }

    internal static string PreserveNames(MachObjectPreserveMetadata preserve)
    {
        List<string> names = [];
        if (preserve.HasFlag(MachObjectPreserveMetadata.Identifier))
            names.Add("identifier");

        if (preserve.HasFlag(MachObjectPreserveMetadata.Entitlements))
            names.Add("entitlements");

        if (preserve.HasFlag(MachObjectPreserveMetadata.Requirements))
            names.Add("requirements");

        if (preserve.HasFlag(MachObjectPreserveMetadata.Flags))
            names.Add("flags");

        if (preserve.HasFlag(MachObjectPreserveMetadata.Runtime))
            names.Add("runtime");

        if (preserve.HasFlag(MachObjectPreserveMetadata.LaunchConstraints))
            names.Add("launch-constraints");

        return string.Join(',', names);
    }

    internal static string DigestName(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => "sha1",
        "SHA256" => "sha256",
        "SHA384" => "sha384",
        _ => throw new NotSupportedException(hash.Name)
    };

    /// <summary>The entitlements in the plist layout of Xcode's template, which codesign embeds as it is.</summary>
    internal static string EntitlementsPlist(IEnumerable<Entitlement> entitlements)
    {
        StringBuilder sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n");

        foreach (Entitlement entitlement in entitlements)
            sb.Append("\t<key>").Append(SecurityElement.Escape(entitlement.Key)).Append("</key>\n\t").Append(entitlement.ToPlistValue()).Append('\n');

        sb.Append("</dict>\n</plist>\n");
        return sb.ToString();
    }
}