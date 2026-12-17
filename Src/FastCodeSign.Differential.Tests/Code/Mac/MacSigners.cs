using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Allocations;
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
        string path = Workspace.NewFile("");
        File.WriteAllBytes(path, input);

        try
        {
            List<string> args = ["--sign", MacKeychain.GetIdentity(tc.Key), "--keychain", MacKeychain.KeychainPath, tc.Timestamp ? $"--timestamp={TimestampAuthority.Instance.Url}" : "--timestamp=none", "--force", "--identifier", tc.Identifier];

            if (tc.Timestamp)
                MacKeychain.TrustTimestampAuthority();

            if (!tc.DefaultDigest)
                args.Add($"--digest-algorithm={DigestName(tc.Hash)}");

            if (tc.Requirement != null)
                args.Add("-r=" + tc.Requirement.Text);

            if (tc.Runtime)
                args.Add("--options=runtime");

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
            Certificate = certificate,
            HashAlgorithm = tc.DefaultDigest ? new SignOptions { Certificate = certificate }.HashAlgorithm : tc.Hash,
            ExistingSignatureBehavior = ExistingSignatureBehavior.Replace,
            Timestamp = tc.Timestamp ? new TimestampOptions { TimestampAuthorityUri = TimestampAuthority.Instance.Url, HashAlgorithm = HashAlgorithmName.SHA256 } : null
        };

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
            SigningFlags = tc.Runtime ? MachObjectSigningFlags.HardenedRuntime : MachObjectSigningFlags.None,
            Entitlements = entitlements,
            Requirements = tc.Requirement?.Build()
        };

        X509Certificate2[] intermediates = SigningKeys.GetIntermediates(tc.Key);
        if (intermediates.Length == 0)
            return CodeSign.SignData(input.ToArray(), options, format, "file", true).ToArray();

        // The API takes intermediates only through the CmsSigner callback
        MemoryAllocation allocation = new MemoryAllocation(input.ToArray());
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, null, "file", true);
        provider.TryRemoveSignature(true); // The arm64 linker signs ad hoc
        provider.WriteSignature(provider.CreateSignature(options, format, s => s.Certificates.AddRange(intermediates)));
        return allocation.GetSpan().ToArray();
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
            sb.Append("\t<key>").Append(System.Security.SecurityElement.Escape(entitlement.Key)).Append("</key>\n\t").Append(entitlement.ToPlistValue()).Append('\n');

        sb.Append("</dict>\n</plist>\n");
        return sb.ToString();
    }
}
