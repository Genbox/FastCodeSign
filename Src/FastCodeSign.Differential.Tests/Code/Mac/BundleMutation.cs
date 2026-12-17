namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A change to a signed bundle, and what both verifiers must conclude. It gets the path of the bundle.</summary>
internal sealed record BundleMutation(string Name, Action<string> Apply, Expectation Expectation);
