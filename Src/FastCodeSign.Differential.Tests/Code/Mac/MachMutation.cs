namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A change to a signed Mach-O file, and what both verifiers must conclude. <paramref name="NeedsEntitlements" /> limits it to inputs signed with entitlements, and <paramref name="NeedsAlternate" /> to inputs with an alternate CodeDirectory.</summary>
internal sealed record MachMutation(string Name, Func<byte[], byte[]> Apply, Expectation Expectation, bool NeedsEntitlements = false, bool NeedsAlternate = false, bool NeedsFat = false);
