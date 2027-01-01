using KeeperPass.Engine.Vault;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Tests;

public class VaultCacheTests
{
    private static InMemoryKeeperStorage Sample()
    {
        var s = new InMemoryKeeperStorage();
        s.VaultSettings.Store(new VaultSettings { SyncDownToken = [1, 2, 3] });
        s.Records.PutEntities([new StorageRecord { RecordUid = "r1", Revision = 7, Version = 3, Data = "enc", Shared = true }]);
        s.RecordKeys.PutLinks([new StorageRecordKey { RecordUid = "r1", SharedFolderUid = s.PersonalScopeUid, RecordKey = "key", RecordKeyType = 1 }]);
        s.Folders.PutEntities([new StorageFolder { FolderUid = "f1", ParentUid = "", FolderType = "user_folder", Data = "fd" }]);
        s.FolderRecords.PutLinks([new StorageFolderRecord { FolderUid = "f1", RecordUid = "r1" }]);
        s.UserEmails.PutLinks([new StorageUserEmail { AccountUid = "a1", Email = "x@example.com" }]);
        return s;
    }

    [Fact]
    public void WriteThenRead_RestoresEveryTable()
    {
        var restored = new InMemoryKeeperStorage();
        Assert.True(VaultCache.Read(VaultCache.Write(Sample()), restored));

        Assert.Equal(new byte[] { 1, 2, 3 }, restored.VaultSettings.Load().SyncDownToken);
        var r = restored.Records.GetEntity("r1");
        Assert.Equal((7L, 3, "enc", true), (r.Revision, r.Version, r.Data, r.Shared));
        var key = Assert.Single(restored.RecordKeys.GetLinksForSubject("r1"));
        Assert.Equal(("key", 1), (key.RecordKey, key.RecordKeyType));
        Assert.Equal("fd", restored.Folders.GetEntity("f1").Data);
        Assert.Single(restored.FolderRecords.GetLinksForSubject("f1"));
        Assert.Equal("x@example.com", Assert.Single(restored.UserEmails.GetAllLinks()).Email);
    }

    [Fact]
    public void Read_RejectsOtherSdkVersion()
    {
        var json = System.Text.Encoding.UTF8.GetString(VaultCache.Write(Sample()));
        var sdk = typeof(VaultOnline).Assembly.GetName().Version!.ToString();
        var tampered = System.Text.Encoding.UTF8.GetBytes(json.Replace($"\"sdk\":\"{sdk}\"", "\"sdk\":\"0.0.0\""));
        Assert.False(VaultCache.Read(tampered, new InMemoryKeeperStorage()));
    }

    [Fact]
    public void SaveThenLoad_UsesProtectedFile()
    {
        var path = Path.Combine(Path.GetTempPath(), "kp-cache-" + Guid.NewGuid().ToString("N") + ".bin");
        var cache = new VaultCache(path);
        try
        {
            cache.Save(Sample());
            Assert.DoesNotContain("x@example.com", File.ReadAllText(path));
            Assert.Equal(7L, cache.Load().Records.GetEntity("r1").Revision);

            File.WriteAllBytes(path, [0, 1, 2]);
            Assert.Empty(cache.Load().Records.GetAll());
            Assert.False(File.Exists(path));
        }
        finally
        {
            cache.Delete();
        }
    }
}
