using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Tests;

/// <summary>The default designated requirement for a signer that is not Apple's follows codesign's DRMaker::nonAppleAnchor.</summary>
public class RequirementsTests
{
    [Theory]
    [InlineData("Acme", "Acme", "Acme", "root", 2)] // The whole chain has the leaf's Organization: the anchor
    [InlineData("Acme", "Acme", "Root Inc", "1", 1)] // The highest CA with the leaf's Organization
    [InlineData("Acme", "Other", "Acme", "leaf", 0)] // The climb stops at the first CA with another Organization
    [InlineData(null, null, null, "leaf", 0)] // A leaf without an Organization is named itself
    public void DefaultRequirementAnchorsAtTheLeafOrganization(string? leafOrganization, string? intermediateOrganization, string? rootOrganization, string slot, int index)
    {
        using RSA rootKey = RSA.Create(2048);
        using RSA intermediateKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);

        using X509Certificate2 root = CreateCa("Root", rootOrganization, rootKey, null, null);
        using X509Certificate2 intermediate = CreateCa("Intermediate", intermediateOrganization, intermediateKey, root, rootKey);
        using X509Certificate2 leaf = Create("Leaf", leafOrganization, leafKey, intermediate, intermediateKey, false);
        X509Certificate2[] chain = [leaf, intermediate, root];

        Requirements requirements = Requirements.CreateDefault("com.example.app", leaf, [intermediate, root]);
        Assert.Equal($"designated => identifier \"com.example.app\" and certificate {slot} = H\"{chain[index].Thumbprint.ToLowerInvariant()}\"", requirements.ToString());
    }

    [Fact]
    public void SelfSignedLeafWithOrganizationIsTheAnchor()
    {
        using RSA key = RSA.Create(2048);
        using X509Certificate2 leaf = CreateCa("Leaf", "Acme", key, null, null);

        Assert.Equal($"designated => identifier a and certificate root = H\"{leaf.Thumbprint.ToLowerInvariant()}\"", Requirements.CreateDefault("a", leaf).ToString());
    }

    private static X509Certificate2 CreateCa(string name, string? organization, RSA key, X509Certificate2? issuer, RSA? issuerKey) => Create(name, organization, key, issuer, issuerKey, true);

    private static X509Certificate2 Create(string name, string? organization, RSA key, X509Certificate2? issuer, RSA? issuerKey, bool ca)
    {
        CertificateRequest request = new CertificateRequest(organization == null ? $"CN={name}" : $"CN={name}, O={organization}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, ca));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        if (!ca)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));

        DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        DateTimeOffset notAfter = DateTimeOffset.UtcNow.AddYears(1);

        if (issuer == null)
            return request.CreateSelfSigned(notBefore, notAfter);

        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;

        using X509Certificate2 certificate = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForRSA(issuerKey!, RSASignaturePadding.Pkcs1), notBefore, notAfter, serial);
        return certificate.CopyWithPrivateKey(key);
    }
}
