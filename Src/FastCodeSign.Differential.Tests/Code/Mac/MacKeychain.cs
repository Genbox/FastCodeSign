using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// Makes the harness's ephemeral signing keys usable by codesign: a keychain of this run holds the identities, and each certificate is trusted for code signing
/// in the admin trust domain, which codesign requires of an identity. The keychain is put first on the user's keychain search list for the run. The trust settings, the search list entry and the keychain are removed when the process exits; certificates
/// that an earlier, killed run left trusted are removed first.
/// </summary>
[SupportedOSPlatform("macos")]
internal static class MacKeychain
{
    private const string SystemKeychain = "/Library/Keychains/System.keychain";
    private const string SubjectPrefix = "FastCodeSign Differential";

    private static readonly ConcurrentDictionary<KeyKind, Lazy<string>> Identities = new ConcurrentDictionary<KeyKind, Lazy<string>>();
    private static readonly string Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private static readonly Lock TrustLock = new Lock();

    private static readonly Lazy<string> Keychain = new Lazy<string>(() =>
    {
        RemoveStaleTrust();

        string path = Path.Combine(Path.GetTempPath(), $"FastCodeSign-Differential-{Guid.NewGuid():N}.keychain-db");
        MacTools.RunChecked(MacTools.Security, "create-keychain", "-p", Password, path);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Cleanup(path);

        MacTools.RunChecked(MacTools.Security, "unlock-keychain", "-p", Password, path);
        MacTools.RunChecked(MacTools.Security, "set-keychain-settings", path); // No automatic locking during a long run

        // codesign only finds identities in keychains on the search list, even with --keychain
        string[] searchList = [.. MacTools.RunChecked(MacTools.Security, "list-keychains", "-d", "user").Split('\n').Select(x => x.Trim().Trim('"')).Where(x => x.Length > 0)];
        OriginalSearchList = searchList;
        MacTools.RunChecked(MacTools.Security, ["list-keychains", "-d", "user", "-s", path, .. searchList]);
        return path;
    });

    private static string[]? OriginalSearchList;

    private static readonly List<string> TrustedFiles = new List<string>();

    private static readonly Lazy<bool> TimestampTrust = new Lazy<bool>(() =>
    {
        _ = Keychain.Value; // Removes trust that a killed run left, and registers the cleanup
        X509Certificate2 authority = TimestampAuthority.Instance.Certificate;
        string pem = Path.Combine(Path.GetDirectoryName(Workspace.NewFile(".pem"))!, "timestamp-authority.pem");
        File.WriteAllText(pem, authority.ExportCertificatePem());

        lock (TrustLock)
        {
            MacTools.RunChecked(MacTools.Sudo, "-n", MacTools.Security, "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "timestamping", "-k", SystemKeychain, pem);
            string kept = Path.Combine(Path.GetTempPath(), $"FastCodeSign-Differential-{authority.Thumbprint}.pem");
            File.Copy(pem, kept, true);
            TrustedFiles.Add(kept);
        }

        return true;
    });

    internal static string KeychainPath => Keychain.Value;

    /// <summary>Imports the key and any intermediates into the keychain and trusts its root, which is the certificate itself when self-signed, once, and returns the SHA-1 thumbprint codesign selects it by.</summary>
    internal static string GetIdentity(KeyKind kind) => Identities.GetOrAdd(kind, k => new Lazy<string>(() => Import(k))).Value;

    private static string Import(KeyKind kind)
    {
        X509Certificate2 certificate = SigningKeys.Get(kind);
        X509Certificate2 root = SigningKeys.GetRoot(kind);
        string keychain = Keychain.Value;
        string dir = Path.GetDirectoryName(Workspace.NewFile(".p12"))!;
        string pfx = Path.Combine(dir, "identity.p12");
        string pem = Path.Combine(dir, "certificate.pem");

        // The keychain import only understands the legacy PKCS #12 encryption
        File.WriteAllBytes(pfx, certificate.ExportPkcs12(new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 2048), Password));
        File.WriteAllText(pem, root.ExportCertificatePem());

        MacTools.RunChecked(MacTools.Security, "import", pfx, "-k", keychain, "-P", Password, "-T", MacTools.Codesign);
        MacTools.RunChecked(MacTools.Security, "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", Password, keychain);

        // codesign embeds the chain it finds in the keychains, so the intermediates go in the run's keychain
        foreach (X509Certificate2 intermediate in SigningKeys.GetIntermediates(kind))
        {
            string intermediatePem = Path.Combine(dir, $"intermediate-{intermediate.Thumbprint}.pem");
            File.WriteAllText(intermediatePem, intermediate.ExportCertificatePem());
            MacTools.RunChecked(MacTools.Security, "import", intermediatePem, "-k", keychain);
        }

        // Trust settings in the admin domain are global, so changes to them are serialized
        lock (TrustLock)
        {
            MacTools.RunChecked(MacTools.Sudo, "-n", MacTools.Security, "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "codeSign", "-k", SystemKeychain, pem);
            string kept = Path.Combine(Path.GetTempPath(), $"FastCodeSign-Differential-{root.Thumbprint}.pem");
            File.Copy(pem, kept, true);
            TrustedFiles.Add(kept);
        }

        return certificate.Thumbprint;
    }

    /// <summary>Trusts the harness's timestamp authority for timestamping, once: codesign refuses a timestamp it does not trust.</summary>
    internal static void TrustTimestampAuthority() => _ = TimestampTrust.Value;

    private static void RemoveStaleTrust()
    {
        // security prints "SHA-1 hash: <hex>" for each match
        (int exitCode, string output) = MacTools.Run(MacTools.Security, "find-certificate", "-a", "-c", SubjectPrefix, "-Z", SystemKeychain);
        if (exitCode != 0)
            return;

        foreach (string line in output.Split('\n'))
        {
            if (!line.StartsWith("SHA-1 hash: ", StringComparison.Ordinal))
                continue;

            string thumbprint = line["SHA-1 hash: ".Length..].Trim();
            string pem = Path.Combine(Path.GetTempPath(), $"FastCodeSign-Differential-{thumbprint}.pem");
            if (File.Exists(pem))
                MacTools.Run(MacTools.Sudo, "-n", MacTools.Security, "remove-trusted-cert", "-d", pem);

            MacTools.Run(MacTools.Sudo, "-n", MacTools.Security, "delete-certificate", "-Z", thumbprint, SystemKeychain);
            File.Delete(pem);
        }
    }

    private static void Cleanup(string keychain)
    {
        string[] files;
        lock (TrustLock)
            files = TrustedFiles.ToArray();

        foreach (string pem in files)
        {
            MacTools.Run(MacTools.Sudo, "-n", MacTools.Security, "remove-trusted-cert", "-d", pem);
            File.Delete(pem);
        }

        if (OriginalSearchList != null)
            MacTools.Run(MacTools.Security, ["list-keychains", "-d", "user", "-s", .. OriginalSearchList]);

        RemoveStaleTrust();
        MacTools.Run(MacTools.Security, "delete-keychain", keychain);
    }
}