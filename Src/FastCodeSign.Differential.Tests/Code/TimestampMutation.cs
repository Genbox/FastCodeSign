using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// A change to the timestamp of a signed file, with the verdict each verifier must reach. The signature itself is untouched, so FastCodeSign must
/// report a valid, trusted signature and only the timestamp status changes. Windows differs: it rejects the whole signature when a timestamp is present
/// but broken, and accepts it when the timestamp is gone. FastCodeSign reports the timestamp status apart, and its Success does not depend on it.
/// </summary>
/// <param name="Windows">The WinVerifyTrust results that are correct for the file.</param>
internal sealed record TimestampMutation(string Name, Func<TimestampedInput, byte[]> Apply, TimestampVerificationStatus Timestamp, WinVerifyTrustResult[] Windows);
