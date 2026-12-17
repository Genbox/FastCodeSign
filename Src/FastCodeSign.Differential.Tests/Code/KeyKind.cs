namespace Genbox.FastCodeSign.Differential.Tests.Code;

internal enum KeyKind
{
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,

    /// <summary>RSA 2048, issued by an intermediate CA under a root CA.</summary>
    RsaChain,

    /// <summary>RSA 2048, self-signed, with a serial number whose first byte has the high bit set.</summary>
    RsaHighSerial,

    /// <summary>RSA 2048, self-signed, with a subject of non-ASCII characters.</summary>
    RsaNonAsciiSubject,

    /// <summary>RSA 2048, self-signed, without the EKU extension.</summary>
    RsaNoEku,

    /// <summary>RSA 2048, self-signed, with only the server authentication EKU.</summary>
    RsaServerAuthEku,

    /// <summary>RSA 2048, self-signed, expired a year ago.</summary>
    RsaExpired
}
