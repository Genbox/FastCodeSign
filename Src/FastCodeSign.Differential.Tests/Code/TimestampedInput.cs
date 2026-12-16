namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>A timestamped file, signed by one of the two signers, and the unsigned file it came from.</summary>
internal sealed record TimestampedInput(string Name, string Extension, byte[] Unsigned, byte[] Signed, bool SignedByWindows);
