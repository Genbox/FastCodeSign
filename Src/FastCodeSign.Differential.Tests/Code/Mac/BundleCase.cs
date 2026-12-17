namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>An application bundle to sign with codesign --deep and with FastCodeSign. <paramref name="Build" /> writes it at the path it is given.</summary>
internal sealed record BundleCase(string Id, Action<string> Build, bool Runtime = false, Entitlement[]? Entitlements = null)
{
    public override string ToString() => Id;
}
