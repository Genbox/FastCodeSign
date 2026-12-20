namespace Genbox.FastCodeSign.Abstracts;

/// <summary>This is an abstraction that functions as a factory to produce a Span over a section of memory.</summary>
public interface IAllocation
{
    ReadOnlySpan<byte> GetReadOnlySpan() => GetSpan();

    /// <summary>Returns writable storage. Read-only allocations throw UnauthorizedAccessException.</summary>
    Span<byte> GetSpan();

    void SetLength(uint length);
}