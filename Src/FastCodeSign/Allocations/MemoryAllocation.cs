using Genbox.FastCodeSign.Abstracts;

namespace Genbox.FastCodeSign.Allocations;

//Note: SetLength() reallocates and copies the whole buffer. A more efficient way of working with memory blobs would avoid this.

public sealed class MemoryAllocation(Memory<byte> data) : IAllocation
{
    private Memory<byte> _data = data; //We keep this field because we ref it in SetLength()

    internal Memory<byte> Data => _data;

    public Span<byte> GetSpan() => _data.Span;

    public void SetLength(uint length)
    {
        byte[] newArr = new byte[length];

        int copyLen = (int)Math.Min(length, _data.Length);

        _data[..copyLen].CopyTo(newArr);
        _data = newArr;
    }

    internal void ReplaceWith(MemoryAllocation completed) => _data = completed._data;
}