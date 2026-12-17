using Genbox.FastCodeSign.Abstracts;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>Options for signing PE files.</summary>
public sealed class PeFormatOptions : IFormatOptions
{
    /// <summary>
    /// Includes the hashes of each page of the image in the signature, as signtool /ph does, so Windows code integrity can check pages as they are loaded.
    /// They are hashed with <see cref="SignOptions.HashAlgorithm" />, as Windows hashes them.
    /// </summary>
    public bool PageHashes { get; set; }
}
