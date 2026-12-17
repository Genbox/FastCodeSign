namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A signed Mach-O file to tamper with.</summary>
internal sealed record MachTamperInput(string Name, byte[] Signed, bool HasEntitlements, bool HasAlternate = false);
