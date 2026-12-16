namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A change to a signed Mach-O file, and what both verifiers must conclude. <paramref name="NeedsEntitlements" /> limits it to inputs signed with entitlements.</summary>
/// <param name="Known">A known difference that makes FastCodeSign accept the file where codesign rejects it.</param>
internal sealed record MachMutation(string Name, Func<byte[], byte[]> Apply, Expectation Expectation, bool NeedsEntitlements = false, MacKnownDifference Known = MacKnownDifference.None);
