using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// A change to the timestamp of a signed file, with the verdict each verifier must reach. The signature itself is untouched. Both verifiers reject
/// the whole signature when a timestamp is present but broken, and accept it when the timestamp is gone. FastCodeSign also reports the timestamp status.
/// </summary>
/// <param name="Windows">The WinVerifyTrust results that are correct for the file.</param>
internal sealed record TimestampMutation(string Name, Func<TimestampedInput, byte[]> Apply, TimestampVerificationStatus Timestamp, WinVerifyTrustResult[] Windows);
