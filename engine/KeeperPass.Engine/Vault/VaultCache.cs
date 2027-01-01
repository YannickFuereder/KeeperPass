using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KeeperSecurity.Storage;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Vault;

/// <summary>
/// Keeps the SDK's vault storage between engine starts, so a start only downloads what changed
/// since the last sync (the stored sync-down token) instead of the whole vault.
///
/// The storage holds what Keeper sends: record data and keys stay encrypted with keys that only a
/// login yields. The file is still wrapped with DPAPI for the current user, because uids, sharing
/// structure and the emails of share participants are in plain text.
///
/// A file written by another SDK version is ignored, so a format change cannot corrupt the vault;
/// the next sync is then a full one.
/// </summary>
internal sealed class VaultCache
{
    private const int Format = 1;
    private static readonly byte[] Entropy = "KeeperPass.VaultCache.v1"u8.ToArray();
    private static readonly string SdkVersion =
        typeof(VaultOnline).Assembly.GetName().Version?.ToString() ?? "";

    private readonly string _path;

    public VaultCache(string path)
    {
        _path = path;
    }

    public string Path => _path;

    /// <summary>The cache file of one account on one server.</summary>
    public static string PathFor(string dataDirectory, string server, byte[] accountUid)
    {
        var id = SHA256.HashData(Encoding.UTF8.GetBytes(server.ToLowerInvariant() + "|" + Convert.ToBase64String(accountUid)));
        return System.IO.Path.Combine(dataDirectory, "vault-" + Convert.ToHexStringLower(id, 0, 16) + ".bin");
    }

    /// <summary>The cached storage, or an empty one if there is no usable cache.</summary>
    public InMemoryKeeperStorage Load()
    {
        var storage = new InMemoryKeeperStorage();
        if (!File.Exists(_path)) return storage;
        try
        {
            var json = ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.CurrentUser);
            if (Read(json, storage)) return storage;
            Log.Info("Vault cache is from another version, doing a full sync.");
        }
        catch (Exception e)
        {
            Log.Warn($"Cannot read vault cache, doing a full sync: {e.GetType().Name}");
        }

        Delete();
        return new InMemoryKeeperStorage();
    }

    /// <summary>Writes the storage. A failure is logged and leaves the previous file in place.</summary>
    public void Save(InMemoryKeeperStorage storage)
    {
        var tmp = _path + ".tmp";
        try
        {
            var data = ProtectedData.Protect(Write(storage), Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(tmp, data);
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception e)
        {
            Log.Warn($"Cannot write vault cache: {e.GetType().Name}");
            try { File.Delete(tmp); } catch { /* best effort */ }
        }
    }

    public void Delete()
    {
        try
        {
            File.Delete(_path);
            File.Delete(_path + ".tmp");
        }
        catch (Exception e)
        {
            Log.Warn($"Cannot delete vault cache: {e.GetType().Name}");
        }
    }

    // ---- serialization: every table of the storage, copied into the SDK's own row classes

    internal static byte[] Write(InMemoryKeeperStorage s)
    {
        var settings = s.VaultSettings.Load();
        var root = new Dictionary<string, object?>
        {
            ["format"] = Format,
            ["sdk"] = SdkVersion,
            ["settings"] = settings is null ? null : Copy<IVaultSettings, VaultSettings>(settings),
            ["records"] = Entities<IStorageRecord, StorageRecord>(s.Records),
            ["shared_folders"] = Entities<IStorageSharedFolder, StorageSharedFolder>(s.SharedFolders),
            ["teams"] = Entities<IStorageTeam, StorageTeam>(s.Teams),
            ["non_shared_data"] = Entities<IStorageNonSharedData, StorageNonSharedData>(s.NonSharedData),
            ["record_keys"] = Links<IStorageRecordKey, StorageRecordKey>(s.RecordKeys),
            ["shared_folder_keys"] = Links<IStorageSharedFolderKey, StorageSharedFolderKey>(s.SharedFolderKeys),
            ["shared_folder_permissions"] = Links<ISharedFolderPermission, StorageSharedFolderPermission>(s.SharedFolderPermissions),
            ["folders"] = Entities<IStorageFolder, StorageFolder>(s.Folders),
            ["folder_records"] = Links<IStorageFolderRecord, StorageFolderRecord>(s.FolderRecords),
            ["record_types"] = Entities<IStorageRecordType, StorageRecordType>(s.RecordTypes),
            ["user_emails"] = Links<IStorageUserEmail, StorageUserEmail>(s.UserEmails),
            ["breach_watch_records"] = Entities<IStorageBreachWatchRecord, StorageBreachWatchRecord>(s.BreachWatchRecords),
            ["kd_folders"] = Entities<IStorageKdFolder, StorageKdFolder>(s.KdFolders),
            ["kd_folder_keys"] = Links<IStorageKdFolderKey, StorageKdFolderKey>(s.KdFolderKeys),
            ["kd_records"] = Entities<IStorageKdRecord, StorageKdRecord>(s.KdRecords),
            ["kd_record_keys"] = Links<IStorageKdRecordKey, StorageKdRecordKey>(s.KdRecordKeys),
            ["kd_folder_records"] = Links<IStorageKdFolderRecord, StorageKdFolderRecord>(s.KdFolderRecords),
            ["kd_folder_accesses"] = Links<IStorageKdFolderAccess, StorageKdFolderAccess>(s.KdFolderAccesses),
            ["kd_record_accesses"] = Links<IStorageKdRecordAccess, StorageKdRecordAccess>(s.KdRecordAccesses),
            ["kd_record_links"] = Links<IStorageKdRecordLink, StorageKdRecordLink>(s.KdRecordLinks),
            ["kd_folder_sharing_states"] = Entities<IStorageKdFolderSharingState, StorageKdFolderSharingState>(s.KdFolderSharingStates),
            ["kd_record_sharing_states"] = Entities<IStorageKdRecordSharingState, StorageKdRecordSharingState>(s.KdRecordSharingStates),
        };
        return JsonSerializer.SerializeToUtf8Bytes(root);
    }

    /// <summary>Fills an empty storage. Returns false if the data was written by another format or SDK.</summary>
    internal static bool Read(byte[] json, InMemoryKeeperStorage s)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("format", out var format) || format.GetInt32() != Format) return false;
        if (!root.TryGetProperty("sdk", out var sdk) || sdk.GetString() != SdkVersion) return false;

        if (root.TryGetProperty("settings", out var settings) && settings.ValueKind == JsonValueKind.Object)
            s.VaultSettings.Store(settings.Deserialize<VaultSettings>()!);
        s.Records.PutEntities(Rows<StorageRecord>(root, "records"));
        s.SharedFolders.PutEntities(Rows<StorageSharedFolder>(root, "shared_folders"));
        s.Teams.PutEntities(Rows<StorageTeam>(root, "teams"));
        s.NonSharedData.PutEntities(Rows<StorageNonSharedData>(root, "non_shared_data"));
        s.RecordKeys.PutLinks(Rows<StorageRecordKey>(root, "record_keys"));
        s.SharedFolderKeys.PutLinks(Rows<StorageSharedFolderKey>(root, "shared_folder_keys"));
        s.SharedFolderPermissions.PutLinks(Rows<StorageSharedFolderPermission>(root, "shared_folder_permissions"));
        s.Folders.PutEntities(Rows<StorageFolder>(root, "folders"));
        s.FolderRecords.PutLinks(Rows<StorageFolderRecord>(root, "folder_records"));
        s.RecordTypes.PutEntities(Rows<StorageRecordType>(root, "record_types"));
        s.UserEmails.PutLinks(Rows<StorageUserEmail>(root, "user_emails"));
        s.BreachWatchRecords.PutEntities(Rows<StorageBreachWatchRecord>(root, "breach_watch_records"));
        s.KdFolders.PutEntities(Rows<StorageKdFolder>(root, "kd_folders"));
        s.KdFolderKeys.PutLinks(Rows<StorageKdFolderKey>(root, "kd_folder_keys"));
        s.KdRecords.PutEntities(Rows<StorageKdRecord>(root, "kd_records"));
        s.KdRecordKeys.PutLinks(Rows<StorageKdRecordKey>(root, "kd_record_keys"));
        s.KdFolderRecords.PutLinks(Rows<StorageKdFolderRecord>(root, "kd_folder_records"));
        s.KdFolderAccesses.PutLinks(Rows<StorageKdFolderAccess>(root, "kd_folder_accesses"));
        s.KdRecordAccesses.PutLinks(Rows<StorageKdRecordAccess>(root, "kd_record_accesses"));
        s.KdRecordLinks.PutLinks(Rows<StorageKdRecordLink>(root, "kd_record_links"));
        s.KdFolderSharingStates.PutEntities(Rows<StorageKdFolderSharingState>(root, "kd_folder_sharing_states"));
        s.KdRecordSharingStates.PutEntities(Rows<StorageKdRecordSharingState>(root, "kd_record_sharing_states"));
        return true;
    }

    private static TC Copy<TI, TC>(TI source) where TC : class, TI, IEntityCopy<TI>, new()
    {
        var row = new TC();
        row.CopyFields(source);
        return row;
    }

    private static List<TC> Entities<TI, TC>(IEntityStorage<TI> storage)
        where TI : IUid where TC : class, TI, IEntityCopy<TI>, new() =>
        storage.GetAll().Select(Copy<TI, TC>).ToList();

    private static List<TC> Links<TI, TC>(ILinkStorage<TI> storage)
        where TI : IUidLink where TC : class, TI, IEntityCopy<TI>, new() =>
        storage.GetAllLinks().Select(Copy<TI, TC>).ToList();

    private static List<T> Rows<T>(JsonElement root, string name) =>
        root.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Array
            ? e.Deserialize<List<T>>() ?? []
            : [];
}
