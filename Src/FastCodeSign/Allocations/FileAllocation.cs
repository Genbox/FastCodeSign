using System.Diagnostics.CodeAnalysis;
using System.IO.MemoryMappedFiles;
using Genbox.FastCodeSign.Abstracts;

namespace Genbox.FastCodeSign.Allocations;

[SuppressMessage("IDisposableAnalyzers.Correctness", "IDISP023:Don\'t use reference types in finalizer context")]
[SuppressMessage("IDisposableAnalyzers.Correctness", "IDISP003:Dispose previous before re-assigning")]
public sealed class FileAllocation : IAllocation, IDisposable
{
    private readonly bool _canWrite;
    private readonly FileStream _fileStream;
    private MemoryMappedFile? _mmf;
    private unsafe byte* _ptr;
    private MemoryMappedViewAccessor? _view;

    /// <summary>Opens a file for reading and writing, or only for reading when it is write-protected or in use, such as a running executable.</summary>
    public FileAllocation(string filePath) : this(filePath, false) {}

    internal FileAllocation(string filePath, bool readOnly)
    {
        FilePath = filePath;

        if (!readOnly)
        {
            try
            {
                _fileStream = new FileStream(filePath, FileMode.Open, FileAccess.ReadWrite);
                _canWrite = true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                // Opening it again for reading throws when the file cannot be read either
            }
        }

        _fileStream ??= new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        CreateProvider();
    }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    public string FilePath { get; }

    public unsafe ReadOnlySpan<byte> GetReadOnlySpan() => new ReadOnlySpan<byte>(_ptr, checked((int)(_view?.Capacity ?? 0)));

    public unsafe Span<byte> GetSpan()
    {
        if (!_canWrite)
            throw new UnauthorizedAccessException("The file was opened read-only, as it is write-protected or in use.");

        if (_view == null)
            return Span<byte>.Empty;

        int length = checked((int)_view.Capacity);
        return new Span<byte>(_ptr, length);
    }

    public void SetLength(uint length)
    {
        if (!_canWrite)
            throw new UnauthorizedAccessException("The file was opened read-only, as it is write-protected or in use, and cannot be resized.");

        Dispose(false);

        _fileStream.SetLength(length);

        CreateProvider();
    }

    public void Dispose() => Dispose(true);

    private unsafe void CreateProvider()
    {
        if (_fileStream.Length == 0)
            return;

        MemoryMappedFileAccess access = _canWrite ? MemoryMappedFileAccess.ReadWrite : MemoryMappedFileAccess.Read;
        _mmf = MemoryMappedFile.CreateFromFile(_fileStream, null, _fileStream.Length, access, HandleInheritability.None, true);
        _view = _mmf.CreateViewAccessor(0, _fileStream.Length, access);

        _view.SafeMemoryMappedViewHandle.AcquirePointer(ref _ptr);
    }

    private unsafe void Dispose(bool all)
    {
        if (_view != null)
        {
            if (_canWrite)
                _view.Flush();

            _view.SafeMemoryMappedViewHandle.ReleasePointer();
            _view.Dispose();
            _view = null;
        }

        _ptr = null;

        _mmf?.Dispose();
        _mmf = null;

        if (all)
            _fileStream.Dispose();
    }
}