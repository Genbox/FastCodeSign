namespace Genbox.FastCodeSign.Native.Authenticode;

/// <summary>An entry of a compound file, as Windows structured storage reads it.</summary>
/// <param name="Path">The names of the storages above it and its own, joined by '/'.</param>
/// <param name="IsStorage">Whether it is a storage. Otherwise it is a stream.</param>
/// <param name="Clsid">The class of a storage.</param>
/// <param name="Data">The data of a stream.</param>
public sealed record CompoundFileEntry(string Path, bool IsStorage, Guid Clsid, byte[] Data);
