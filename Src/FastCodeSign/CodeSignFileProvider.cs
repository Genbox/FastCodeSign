using System.Diagnostics.CodeAnalysis;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;

namespace Genbox.FastCodeSign;

public sealed class CodeSignFileProvider : CodeSignProvider, IDisposable
{
    private readonly FileAllocation _allocation;

    internal CodeSignFileProvider(IFormatHandler handler, FileAllocation allocation, string fileName) : base(handler, allocation, fileName)
    {
        _allocation = allocation;
    }

    [SuppressMessage("IDisposableAnalyzers.Correctness", "IDISP007:Don't dispose injected", Justification = "CodeSignProvider.FromFile() transfers ownership of the allocation to this provider.")]
    public void Dispose() => _allocation.Dispose();
}