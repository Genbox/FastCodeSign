namespace Genbox.FastCodeSign.MachObjects;

/// <summary>
/// The option flags codesign takes with -o (--options), which go in the CodeDirectory flags.
/// </summary>
[Flags]
public enum MachObjectSigningFlags
{
    None = 0,

    /// <summary>
    /// Enables the macOS hardened runtime (-o runtime).
    /// </summary>
    HardenedRuntime = 1,

    /// <summary>The process is killed when it becomes dynamically invalid (-o kill).</summary>
    Kill = 2,

    /// <summary>The process prefers to be denied access to resources that would make it invalid (-o hard).</summary>
    Hard = 4,

    /// <summary>The code can host guest code (-o host).</summary>
    Host = 8,

    /// <summary>
    /// Every verification considers the expiry of the certificates (-o expires), whatever the verifier asks for, so the signature stops being trusted once a certificate
    /// in the chain has expired.
    /// </summary>
    Expires = 16,

    /// <summary>The process can only load libraries signed by Apple or with its own team identifier (-o library).</summary>
    LibraryValidation = 32
}