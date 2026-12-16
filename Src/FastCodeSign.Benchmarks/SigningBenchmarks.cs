using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Benchmarks;

[MemoryDiagnoser]
public class SigningBenchmarks
{
    private byte[] _image = null!;
    private X509Certificate2 _certificate = null!;

    [Params(1, 16)]
    public int SizeMiB { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        // Use the benchmark assembly as a PE with a variable-length overlay.
        _image = new byte[SizeMiB * 1024 * 1024];
        File.ReadAllBytes(typeof(SigningBenchmarks).Assembly.Location).CopyTo(_image, 0);
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Signing benchmark", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        _certificate?.Dispose();
        _certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Benchmark]
    public int SignPe() => CodeSign.SignData(_image, _certificate, "benchmark.dll").Length;

    [GlobalCleanup]
    public void Cleanup() => _certificate.Dispose();
}