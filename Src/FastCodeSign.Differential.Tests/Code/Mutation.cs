namespace Genbox.FastCodeSign.Differential.Tests.Code;

internal sealed record Mutation(string Name, Func<byte[], byte[]> Apply, Expectation Expectation);
