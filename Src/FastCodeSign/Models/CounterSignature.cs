using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Models;

// ReSharper disable once NotAccessedPositionalProperty.Global // Public API
public sealed record CounterSignature(X509Certificate2 Certificate, HashAlgorithmName HashAlgorithm, DateTime TimeStamp);