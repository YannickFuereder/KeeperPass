using System.Security.Cryptography;
using KeeperSecurity.Configuration;

namespace KeeperPass.Engine.Security;

/// <summary>
/// Stores the SDK configuration (device token, device key, clone code for persistent login)
/// encrypted with DPAPI for the current user. The SDK's default loader writes plain JSON,
/// which would let anyone who copies the file resume the session.
/// </summary>
internal sealed class DpapiConfigurationLoader : IJsonConfigurationLoader
{
    private static readonly byte[] Entropy = "KeeperPass.Config.v1"u8.ToArray();
    private readonly string _path;

    public DpapiConfigurationLoader(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    }

    public byte[]? LoadJson()
    {
        if (!File.Exists(_path)) return null;
        try
        {
            var data = File.ReadAllBytes(_path);
            return ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (Exception e)
        {
            Log.Warn($"Cannot read configuration, starting fresh: {e.GetType().Name}");
            return null;
        }
    }

    public void StoreJson(byte[] json)
    {
        var data = ProtectedData.Protect(json, Entropy, DataProtectionScope.CurrentUser);
        var tmp = _path + ".tmp";
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, _path, overwrite: true);
    }
}
