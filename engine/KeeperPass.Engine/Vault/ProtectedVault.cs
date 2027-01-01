using System.Collections;
using System.Reflection;
using System.Text;
using System.Text.Json;
using KeeperPass.Engine.Security;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Vault;

/// <summary>
/// VaultOnline with lazy decryption (SPEC §4.2).
///
/// Idle state: every cached record is a stub without secret values, and every key array the
/// SDK holds is sealed in place with CryptProtectMemory. All SDK work runs inside
/// <see cref="RunAsync{T}"/>, which unseals, runs the operation, strips the cache, re-seals
/// and compacts the heap. Nothing may call SDK methods on this vault outside that gate.
///
/// The SDK's own auto sync is never enabled: its background syncs would run with sealed keys.
/// Push notifications are handled here and raise <see cref="RemoteChanged"/>; the host syncs
/// through the gate.
/// </summary>
internal sealed class ProtectedVault : VaultOnline
{
    private static readonly FieldInfo? NsfRecordsField =
        typeof(VaultData).GetField("KeeperNSFRecords", BindingFlags.Instance | BindingFlags.NonPublic);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly KeySealer _sealer = new();
    private readonly bool _protect;
    private readonly Dictionary<string, string[]> _secretRefs = new();
    private readonly VaultCache? _cache;
    private int _pushPending;

    /// <param name="cache">Where the storage is kept between starts; null keeps it in memory only.</param>
    public ProtectedVault(IAuthentication auth, bool protect, VaultCache? cache)
        : base(auth, cache?.Load() ?? new InMemoryKeeperStorage(), autoKeepAlive: true, usePushNotifications: false)
    {
        _protect = protect;
        _cache = cache;
        AutoSync = false;
        auth.PushNotifications?.RegisterCallback(OnPush);
        Secure();
    }

    /// <summary>Raised (debounced) when Keeper reports a change to the vault.</summary>
    public event Action? RemoteChanged;

    public bool Protected => _protect;

    public async Task<T> RunAsync<T>(Func<Task<T>> operation)
    {
        await _gate.WaitAsync();
        try
        {
            if (_protect) _sealer.UnsealAll();
            try
            {
                return await operation();
            }
            finally
            {
                Secure();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Reads stub data under the gate without unsealing anything.</summary>
    public async Task<T> ReadAsync<T>(Func<T> read)
    {
        await _gate.WaitAsync();
        try
        {
            return read();
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task SyncAsync() => RunAsync(async () =>
    {
        await SyncAndStoreAsync();
        return true;
    });

    /// <summary>Incremental sync from the stored token, then the storage is written to the cache.</summary>
    private async Task SyncAndStoreAsync()
    {
        await SyncDown();
        if (_cache is not null && Storage is InMemoryKeeperStorage storage) _cache.Save(storage);
    }

    /// <summary>References of secret fields that have a value. Call under <see cref="ReadAsync{T}"/>.</summary>
    public IReadOnlyList<string> SecretRefs(string recordUid) =>
        _secretRefs.TryGetValue(recordUid, out var refs) ? refs : [];

    /// <summary>
    /// Decrypts one record from storage and returns the UTF-8 bytes of one field value,
    /// or null if the record or field does not exist. The caller must zero the result.
    /// </summary>
    public Task<byte[]?> ReadFieldAsync(string recordUid, string reference) => RunAsync(() =>
    {
        if (!TryLoadKeeperRecord(recordUid, out var full)) return Task.FromResult<byte[]?>(null);
        var value = FieldValue(full, reference);
        return Task.FromResult(value is null ? null : Encoding.UTF8.GetBytes(value));
    });

    /// <summary>Current TOTP code for a one-time-code field: (code, seconds elapsed, period).</summary>
    public Task<(string Code, int Elapsed, int Period)?> TotpAsync(string recordUid, string reference) => RunAsync(() =>
    {
        if (!TryLoadKeeperRecord(recordUid, out var full)) return Task.FromResult<(string, int, int)?>(null);
        var url = FieldValue(full, reference);
        if (url is null) return Task.FromResult<(string, int, int)?>(null);
        var totp = CryptoUtils.GetTotpCode(url);
        return Task.FromResult<(string, int, int)?>(totp is null ? null : (totp.Item1, totp.Item2, totp.Item3));
    });

    /// <summary>Attachments of a record: files linked by fileRef fields, legacy attachments, or the file itself.</summary>
    public IEnumerable<IAttachment> Attachments(KeeperRecord record) => RecordAttachments(record);

    /// <summary>Decrypts one attachment and writes it to <paramref name="path"/>.</summary>
    public Task DownloadAttachmentAsync(string recordUid, string attachmentId, string path) => RunAsync(async () =>
    {
        if (!TryGetKeeperRecord(recordUid, out var record)) throw new KeyNotFoundException("Record not found.");
        var tmp = path + ".kpdownload";
        try
        {
            await using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                await DownloadAttachment(record, attachmentId, fs);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
        return true;
    });

    // ---- writes (SPEC §4.2 step 6)
    // Every write loads the full record itself, so a stub never reaches UpdateRecord. Each write
    // ends with a sync inside the gate, which also replaces any sync the SDK scheduled.

    private async Task<T> WriteAsync<T>(Func<Task<T>> operation) => await RunAsync(async () =>
    {
        var result = await operation();
        await SyncAndStoreAsync();
        return result;
    });

    private KeeperRecord LoadFull(string uid) =>
        TryLoadKeeperRecord(uid, out var full) ? full : throw new KeyNotFoundException("Record not found.");

    /// <summary>The full record as editor JSON (UTF-8). The caller must zero the result.</summary>
    public Task<byte[]> ReadForEditAsync(string uid) => RunAsync(() =>
        Task.FromResult(Encoding.UTF8.GetBytes(RecordJson.Serialize(LoadFull(uid)).ToJsonString())));

    public Task<System.Text.Json.Nodes.JsonObject> SchemaAsync() => RunAsync(() => Task.FromResult(RecordJson.Schema(this)));

    /// <summary>Creates a record (no uid) or updates one. Returns the record uid.</summary>
    public Task<string> SaveRecordAsync(System.Text.Json.Nodes.JsonObject data) => WriteAsync(async () =>
    {
        var uid = (string?)data["uid"];
        if (string.IsNullOrEmpty(uid))
        {
            var created = await CreateRecord(RecordJson.Create(data), (string?)data["folder_uid"]);
            return created.Uid;
        }

        var full = LoadFull(uid);
        RecordJson.Apply(full, data);
        await UpdateRecord(full);
        return uid;
    });

    public Task DeleteRecordsAsync(RecordPath[] paths) => WriteAsync(async () =>
    {
        await DeleteRecords(paths);
        return true;
    });

    public Task MoveRecordsAsync(RecordPath[] paths, string? toFolder, bool link) => WriteAsync(async () =>
    {
        await MoveRecords(paths, toFolder ?? "", link);
        return true;
    });

    public Task<string> CreateFolderAsync(string name, string? parent, bool shared) => WriteAsync(async () =>
    {
        var options = shared
            ? new SharedFolderOptions { CanEdit = true, CanShare = true, ManageRecords = true, ManageUsers = true }
            : null;
        var folder = await CreateFolder(name, string.IsNullOrEmpty(parent) ? null : parent, options);
        return folder.FolderUid;
    });

    public Task RenameFolderAsync(string uid, string name) => WriteAsync(async () =>
    {
        await RenameFolder(uid, name);
        return true;
    });

    public Task DeleteFolderAsync(string uid) => WriteAsync(async () =>
    {
        await DeleteFolder(uid);
        return true;
    });

    public Task UploadAttachmentAsync(string uid, string path) => WriteAsync(async () =>
    {
        var full = LoadFull(uid);
        using var task = new FileAttachmentUploadTask(path, null, false);
        await UploadAttachment(full, task);
        return true;
    });

    public Task DeleteAttachmentAsync(string uid, string attachmentId) => WriteAsync(async () =>
    {
        var full = LoadFull(uid);
        await DeleteAttachment(full, attachmentId);
        return true;
    });

    /// <summary>Zeroes all keys. The vault cannot be used afterwards; the engine restarts on lock.</summary>
    public async Task DestroyAsync()
    {
        await _gate.WaitAsync();
        Auth.PushNotifications?.RemoveCallback(OnPush);
        _sealer.DestroyAll();
        _keeperRecords.Clear();
        _secretRefs.Clear();
        Scrub();
    }

    public VaultDiagnostics Diagnostics() => new(
        Protected: _protect,
        Sealed: _sealer.IsSealed,
        TrackedKeys: _sealer.TrackedCount,
        SkippedKeys: _sealer.SkippedCount,
        Records: _keeperRecords.Count,
        SecretValuesInCache: _keeperRecords.Values.Sum(RecordStubber.CountSecrets),
        NsfRecords: (NsfRecordsField?.GetValue(this) as ICollection)?.Count ?? -1,
        ManagedHeapBytes: GC.GetTotalMemory(false));

    public IEnumerable<KeeperRecord> CachedRecords => _keeperRecords.Values;

    private bool OnPush(NotificationEvent evt)
    {
        if (evt?.Event is not ("sync" or "sharing_notice") || !evt.Sync) return false;
        if (Interlocked.Exchange(ref _pushPending, 1) == 1) return false;
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(2));
            Interlocked.Exchange(ref _pushPending, 0);
            RemoteChanged?.Invoke();
        });
        return false;
    }

    private void Secure()
    {
        if (!_protect) return;
        try
        {
            var present = new List<string>();
            foreach (var record in _keeperRecords.Values)
            {
                present.Clear();
                // A record that had values was freshly decrypted, so its field list is current.
                // Stubs from earlier passes remove nothing and keep their previous entry.
                if (RecordStubber.Strip(record, present) > 0)
                    _secretRefs[record.Uid] = present.ToArray();
            }

            foreach (var uid in _secretRefs.Keys.Where(uid => !_keeperRecords.ContainsKey(uid)).ToList())
                _secretRefs.Remove(uid);

            TrackKeys();
        }
        finally
        {
            _sealer.SealAll();
            Scrub();
        }
    }

    private void TrackKeys()
    {
        var ctx = Auth.AuthContext;
        _sealer.Track(ctx.DataKey);
        _sealer.Track(ctx.ClientKey);
        _sealer.Track(ClientKey);
        foreach (var r in _keeperRecords.Values) _sealer.Track(r.RecordKey);
        foreach (var sf in SharedFolders) _sealer.Track(sf.SharedFolderKey);
        foreach (var t in Teams) _sealer.Track(t.TeamKey);
        foreach (var f in Folders) _sealer.Track(f.FolderKey);
    }

    private static void Scrub()
    {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }

    private static string? FieldValue(KeeperRecord record, string reference)
    {
        switch (record)
        {
            case TypedRecord t:
                if (reference == FieldRef.Notes) return t.Notes;
                var part = FieldRef.SplitPart(ref reference);
                ITypedField? f = null;
                if (FieldRef.TryParseIndex(reference, 'f', out var fi) && fi < t.Fields.Count) f = t.Fields[fi];
                else if (FieldRef.TryParseIndex(reference, 'c', out var ci) && ci < t.Custom.Count) f = t.Custom[ci];
                if (f is null || f.Count == 0) return null;
                var value0 = f.GetValueAt(0);
                if (value0 is FieldTypeKeyPair kp && part is not null)
                    return part switch
                    {
                        FieldRef.PublicKey => kp.PublicKey,
                        FieldRef.PrivateKey => kp.PrivateKey,
                        _ => null,
                    };
                return value0 switch
                {
                    null => null,
                    string s => s,
                    var o => JsonSerializer.Serialize(o, o.GetType()),
                };

            case PasswordRecord p:
                if (FieldRef.TryParseIndex(reference, 'x', out var xi))
                    return xi < p.Custom.Count ? p.Custom[xi].Value : null;
                return reference switch
                {
                    FieldRef.Password => p.Password,
                    FieldRef.Notes => p.Notes,
                    FieldRef.Totp => p.Totp,
                    FieldRef.Login => p.Login,
                    FieldRef.Url => p.Link,
                    _ => null,
                };

            default:
                return null;
        }
    }
}

internal sealed record VaultDiagnostics(
    bool Protected,
    bool Sealed,
    int TrackedKeys,
    int SkippedKeys,
    int Records,
    int SecretValuesInCache,
    int NsfRecords,
    long ManagedHeapBytes);
