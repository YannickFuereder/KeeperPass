using System.Runtime.CompilerServices;

namespace KeeperPass.Engine.Security;

/// <summary>
/// Seals the SDK's own key arrays in place while the vault is idle.
///
/// The SDK keeps record, shared-folder, team and account keys as plain byte[] and hands
/// the same references around internally. Encrypting those arrays in place keeps every
/// reference valid: they only have to be unsealed again before the SDK touches them.
///
/// Keys are tracked weakly. Arrays the SDK has dropped are sealed and unsealed together
/// with the live ones until they are collected, so a key that is still referenced somewhere
/// we did not see can never end up in a different state from the rest.
/// </summary>
internal sealed class KeySealer
{
    private readonly ConditionalWeakTable<byte[], object> _known = new();
    private readonly List<WeakReference<byte[]>> _keys = new();
    private static readonly object Marker = new();

    public bool IsSealed { get; private set; }

    public int TrackedCount
    {
        get
        {
            Prune();
            return _keys.Count;
        }
    }

    public int SkippedCount { get; private set; }

    /// <summary>Adds a key. Must only be called while unsealed, when every array is plaintext.</summary>
    public void Track(byte[]? key)
    {
        if (IsSealed) throw new InvalidOperationException("Cannot track keys while sealed.");
        if (key is null) return;
        if (!ProtectedMemory.CanProtect(key))
        {
            SkippedCount++;
            return;
        }

        if (_known.TryGetValue(key, out _)) return;
        _known.Add(key, Marker);
        _keys.Add(new WeakReference<byte[]>(key));
    }

    public void SealAll()
    {
        if (IsSealed) return;
        foreach (var key in Alive()) ProtectedMemory.Protect(key);
        IsSealed = true;
    }

    public void UnsealAll()
    {
        if (!IsSealed) return;
        foreach (var key in Alive()) ProtectedMemory.Unprotect(key);
        IsSealed = false;
    }

    /// <summary>Zeroes every tracked key. Used on lock/logout; the vault is unusable afterwards.</summary>
    public void DestroyAll()
    {
        foreach (var key in Alive()) System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        _keys.Clear();
        _known.Clear();
        IsSealed = false;
    }

    private IEnumerable<byte[]> Alive()
    {
        Prune();
        foreach (var weak in _keys)
        {
            if (weak.TryGetTarget(out var key)) yield return key;
        }
    }

    private void Prune() => _keys.RemoveAll(w => !w.TryGetTarget(out _));
}
