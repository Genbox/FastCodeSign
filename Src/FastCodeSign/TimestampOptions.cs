using System.Security.Cryptography;

namespace Genbox.FastCodeSign;

/// <summary>Configuration for RFC3161 timestamping.</summary>
public sealed class TimestampOptions
{
    internal const int DefaultMaximumResponseSizeBytes = 1024 * 1024;

    /// <summary>The URI of the timestamp authority.</summary>
    public required Uri TimestampAuthorityUri { get; set; }

    /// <summary>The hash algorithm used for the timestamp request.</summary>
    public HashAlgorithmName HashAlgorithm { get; set; } = HashAlgorithmName.SHA256;

    /// <summary>The HTTP client used for timestamp requests. It is not disposed by FastCodeSign.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>The timeout for each timestamp request, or null to rely on the HTTP client.</summary>
    public TimeSpan? Timeout { get; set; } = TimeSpan.FromSeconds(100);

    /// <summary>The maximum permitted timestamp response size in bytes.</summary>
    public int MaximumResponseSizeBytes { get; set; } = DefaultMaximumResponseSizeBytes;

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    /// <summary>Gets or sets whether timestamp responses must include a Content-Type header.</summary>
    public bool RequireResponseContentType { get; set; }

    /// <summary>
    /// Gets or sets whether the timestamp request carries a random nonce, which the response must echo, so a replayed response is rejected (RFC 3161 section
    /// 2.4.1). Defaults to true. Windows (SignerSignEx3) sends no nonce, so set it to false to send the same request as Windows.
    /// </summary>
    public bool UseNonce { get; set; } = true;
}