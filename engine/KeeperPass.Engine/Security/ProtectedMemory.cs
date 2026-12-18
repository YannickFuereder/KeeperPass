using System.ComponentModel;
using KeeperPass.Engine.Native;

namespace KeeperPass.Engine.Security;

/// <summary>
/// In-place encryption of byte arrays with CryptProtectMemory (SAME_PROCESS).
/// The encryption key is held by the OS and bound to this process, so a sealed
/// buffer found in a memory dump cannot be decrypted outside of it.
/// </summary>
internal static class ProtectedMemory
{
    public static bool CanProtect(byte[]? data) =>
        data is { Length: > 0 } && data.Length % Win32.CRYPTPROTECTMEMORY_BLOCK_SIZE == 0;

    public static unsafe void Protect(byte[] data)
    {
        EnsureBlockSize(data);
        fixed (byte* p = data)
        {
            if (!Win32.CryptProtectMemory(p, (uint)data.Length, Win32.CRYPTPROTECTMEMORY_SAME_PROCESS))
                throw new Win32Exception();
        }
    }

    public static unsafe void Unprotect(byte[] data)
    {
        EnsureBlockSize(data);
        fixed (byte* p = data)
        {
            if (!Win32.CryptUnprotectMemory(p, (uint)data.Length, Win32.CRYPTPROTECTMEMORY_SAME_PROCESS))
                throw new Win32Exception();
        }
    }

    private static void EnsureBlockSize(byte[] data)
    {
        if (!CanProtect(data))
            throw new ArgumentException($"Length must be a positive multiple of {Win32.CRYPTPROTECTMEMORY_BLOCK_SIZE}.", nameof(data));
    }
}

/// <summary>
/// A secret held sealed in memory. Plaintext is only reachable inside <see cref="Use{T}"/>.
/// Payloads are padded to the CryptProtectMemory block size; the real length is kept separately.
/// </summary>
internal sealed class SealedBuffer : IDisposable
{
    private readonly byte[] _buffer;
    private readonly int _length;
    private readonly object _lock = new();
    private bool _disposed;

    private SealedBuffer(byte[] buffer, int length)
    {
        _buffer = buffer;
        _length = length;
    }

    /// <summary>Copies <paramref name="plaintext"/> into a sealed buffer and zeroes the source.</summary>
    public static SealedBuffer TakeOwnership(byte[] plaintext)
    {
        var block = (int)Win32.CRYPTPROTECTMEMORY_BLOCK_SIZE;
        var padded = GC.AllocateArray<byte>(Math.Max(block, (plaintext.Length + block - 1) / block * block), pinned: true);
        plaintext.CopyTo(padded, 0);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
        ProtectedMemory.Protect(padded);
        return new SealedBuffer(padded, plaintext.Length);
    }

    public T Use<T>(Func<ReadOnlySpan<byte>, T> use)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ProtectedMemory.Unprotect(_buffer);
            try
            {
                return use(_buffer.AsSpan(0, _length));
            }
            finally
            {
                ProtectedMemory.Protect(_buffer);
            }
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(_buffer);
            _disposed = true;
        }
    }
}
