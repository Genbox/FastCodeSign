using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign;

/// <summary>Configures managed certificate-chain verification for code signatures.</summary>
public sealed class CodeSignVerificationOptions
{
    private readonly IReadOnlyList<string> _applicationPolicyOids = Array.AsReadOnly(new[] { "1.3.6.1.5.5.7.3.3" });
    private readonly IReadOnlyList<X509Certificate2> _customTrustRoots = Array.AsReadOnly(Array.Empty<X509Certificate2>());
    private readonly int? _signatureIndex;

    /// <summary>Gets or sets the time used when no trusted timestamp is used.</summary>
    public DateTime? VerificationTime { get; init; }

    public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.Online;
    public X509RevocationFlag RevocationFlag { get; init; } = X509RevocationFlag.ExcludeRoot;
    public X509ChainTrustMode TrustMode { get; init; } = X509ChainTrustMode.System;

    /// <summary>Gets or sets the custom roots used when <see cref="TrustMode" /> is <see cref="X509ChainTrustMode.CustomRootTrust" />.</summary>
    [AllowNull]
    public IEnumerable<X509Certificate2> CustomTrustRoots
    {
        get => _customTrustRoots;
        init => _customTrustRoots = Array.AsReadOnly((value ?? Array.Empty<X509Certificate2>()).ToArray());
    }

    /// <summary>Gets or sets EKU OIDs required on signing certificates. Defaults to code signing.</summary>
    [AllowNull]
    public IEnumerable<string> ApplicationPolicyOids
    {
        get => _applicationPolicyOids;
        init => _applicationPolicyOids = Array.AsReadOnly((value ?? Array.Empty<string>()).ToArray());
    }

    /// <summary>Gets or sets whether a trusted timestamp (RFC3161 or Authenticode PKCS#9 counter-signature) determines the signing certificate validation time.</summary>
    public bool UseTimestampTime { get; init; } = true;

    /// <summary>
    /// Gets or sets whether a signer certificate must be within its validity period at the verification time. Unset, each format follows its platform's tools:
    /// Mach-O files and bundles do not check it, as Apple's codesign does not unless asked to (kSecCSConsiderExpiration), so a signature stays valid after its
    /// certificates expire. Windows formats check it, as Windows does. Set it to true to check expiry for Mach-O files too.
    /// </summary>
    public bool? ConsiderExpiration { get; init; }

    /// <summary>
    /// Gets or sets the one signature to verify, as signtool verify /ds does: 0 is the primary signature, and 1 and up its nested signatures, the most recently
    /// appended first. Unset, every signature is verified. A file without a signature at the index verifies as <see cref="Models.SignatureIntegrityStatus.NotSigned" />.
    /// </summary>
    public int? SignatureIndex
    {
        get => _signatureIndex;
        init
        {
            if (value < 0)
                throw new ArgumentOutOfRangeException(nameof(value), value, "The signature index cannot be negative.");

            _signatureIndex = value;
        }
    }
}