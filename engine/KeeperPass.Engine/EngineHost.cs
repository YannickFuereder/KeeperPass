using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using KeeperPass.Engine.Auth;
using KeeperPass.Engine.Ipc;
using KeeperPass.Engine.Vault;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine;

internal sealed record EngineOptions(bool Protect, string DataDirectory);

internal sealed class EngineHost
{
    private const int ProtocolVersion = 1;

    private readonly RpcServer _rpc;
    private readonly EngineOptions _options;
    private readonly SecureChannel _channel = new();
    private readonly AuthService _auth;
    private ProtectedVault? _vault;
#if DEBUG
    // Positive control for the memory test: a fully decrypted record kept alive on purpose.
    private KeeperRecord? _held;
#endif

    public EngineHost(RpcServer rpc, EngineOptions options)
    {
        _rpc = rpc;
        _options = options;
        _auth = new AuthService(Path.Combine(options.DataDirectory, "keeper-config.bin"));
        _auth.StepChanged += step => _ = _rpc.NotifyAsync("auth.step", step);
    }

    public async Task<JsonNode?> HandleAsync(string method, JsonObject p, CancellationToken ct)
    {
        if (method != "session.init" && !_channel.IsEstablished)
            throw new RpcException(RpcErrors.NotInitialized, "Call session.init first.");

        switch (method)
        {
            case "session.init":
                _channel.Establish(Convert.FromBase64String(Str(p, "core_pub")));
                return new JsonObject
                {
                    ["engine_pub"] = Convert.ToBase64String(_channel.PublicKey),
                    ["protocol"] = ProtocolVersion,
                    ["engine_version"] = Assembly.GetExecutingAssembly().GetName().Version?.ToString(),
                    ["protected"] = _options.Protect,
                    ["pid"] = Environment.ProcessId,
                };

            case "auth.last":
            {
                var (username, server) = _auth.LastLogin();
                return new JsonObject { ["username"] = username, ["server"] = server };
            }

            case "auth.start":
                return await _auth.StartAsync(
                    Str(p, "username"),
                    (string?)p["server"],
                    resume: (bool?)p["resume"] ?? true,
                    persistentLogin: (bool?)p["persistent_login"] ?? false);

            case "auth.submit":
            {
                var action = Str(p, "action");
                var secret = p["secret"] is null ? null : _channel.Decrypt(p["secret"], "req|auth.submit|" + action);
                return await _auth.SubmitAsync(action, p, secret);
            }

            case "auth.cancel":
                _auth.Cancel();
                return null;

            case "auth.logout":
            {
                // Logging out forgets the account on this device, cached vault included.
                // Locking only stops the engine and keeps the cache.
                var cache = _auth.Connected is { } connected ? Cache(connected) : null;
                if (_vault is not null) await _vault.DestroyAsync();
                _vault = null;
                cache?.Delete();
                await _auth.LogoutAsync();
                return null;
            }

            case "vault.sync":
            {
                var vault = Vault();
                await vault.SyncAsync();
                return await vault.ReadAsync(() => (JsonNode)Summary(vault));
            }

            case "vault.tree":
            {
                var vault = Vault();
                return await vault.ReadAsync(() => (JsonNode)Tree(vault));
            }

            case "record.get_secret":
            {
                var uid = Str(p, "uid");
                var reference = Str(p, "ref");
                var value = await Vault().ReadFieldAsync(uid, reference)
                            ?? throw new RpcException(RpcErrors.NotFound, "Record or field not found.");
                try
                {
                    return _channel.Encrypt(value, "res|record.get_secret|" + uid + "|" + reference);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(value);
                }
            }

            case "record.meta":
            {
                var vault = Vault();
                var uid = Str(p, "uid");
                return await vault.ReadAsync(() => vault.TryGetKeeperRecord(uid, out var r)
                    ? (JsonNode)RecordMeta(r, vault.SecretRefs(uid))
                    : throw new RpcException(RpcErrors.NotFound, "Record not found."));
            }

            case "record.types":
                return await Vault().SchemaAsync();

            case "record.get_full":
            {
                var uid = Str(p, "uid");
                var bytes = await Vault().ReadForEditAsync(uid);
                try
                {
                    return _channel.Encrypt(bytes, "res|record.get_full|" + uid);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }

            case "record.save":
            {
                var plain = _channel.Decrypt(p["secret"], "req|record.save|");
                try
                {
                    var data = JsonNode.Parse(plain) as JsonObject
                               ?? throw new RpcException(RpcErrors.InvalidParams, "Invalid record.");
                    return new JsonObject { ["uid"] = await Vault().SaveRecordAsync(data) };
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }

            case "record.delete":
                await Vault().DeleteRecordsAsync(Paths(p));
                return null;

            case "record.move":
                await Vault().MoveRecordsAsync(Paths(p), (string?)p["to"], (bool?)p["link"] ?? false);
                return null;

            case "folder.create":
                return new JsonObject
                {
                    ["uid"] = await Vault().CreateFolderAsync(Str(p, "name"), (string?)p["parent"], (bool?)p["shared"] ?? false),
                };

            case "folder.rename":
                await Vault().RenameFolderAsync(Str(p, "uid"), Str(p, "name"));
                return null;

            case "folder.delete":
                await Vault().DeleteFolderAsync(Str(p, "uid"));
                return null;

            case "attachment.upload":
            {
                var path = Str(p, "path");
                if (!Path.IsPathFullyQualified(path) || !File.Exists(path))
                    throw new RpcException(RpcErrors.InvalidParams, "File not found.");
                await Vault().UploadAttachmentAsync(Str(p, "uid"), path);
                return null;
            }

            case "attachment.delete":
                await Vault().DeleteAttachmentAsync(Str(p, "uid"), Str(p, "attachment_id"));
                return null;

            case "generator.generate":
            {
                var value = Encoding.UTF8.GetBytes(Generator.Generate(p));
                try
                {
                    return _channel.Encrypt(value, "res|generator.generate");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(value);
                }
            }

            case "record.download_attachment":
            {
                var path = Str(p, "path");
                if (!Path.IsPathFullyQualified(path) || Directory.Exists(path))
                    throw new RpcException(RpcErrors.InvalidParams, "Invalid target path.");
                await Vault().DownloadAttachmentAsync(Str(p, "uid"), Str(p, "attachment_id"), path);
                return null;
            }

            case "totp.code":
            {
                var totp = await Vault().TotpAsync(Str(p, "uid"), Str(p, "ref"))
                           ?? throw new RpcException(RpcErrors.NotFound, "No valid one-time code in this field.");
                return new JsonObject
                {
                    ["code"] = totp.Code,
                    ["elapsed"] = totp.Elapsed,
                    ["period"] = totp.Period,
                };
            }

            case "diag.status":
            {
                var vault = _vault;
                if (vault is null) return new JsonObject { ["vault"] = null };
                return await vault.ReadAsync(() =>
                {
                    var d = vault.Diagnostics();
                    return (JsonNode)new JsonObject
                    {
                        ["protected"] = d.Protected,
                        ["sealed"] = d.Sealed,
                        ["tracked_keys"] = d.TrackedKeys,
                        ["skipped_keys"] = d.SkippedKeys,
                        ["records"] = d.Records,
                        ["secret_values_in_cache"] = d.SecretValuesInCache,
                        ["nsf_records"] = d.NsfRecords,
                        ["managed_heap_bytes"] = d.ManagedHeapBytes,
                    };
                });
            }

#if DEBUG
            case "diag.hold_plain":
            {
                var uid = Str(p, "uid");
                _held = await Vault().RunAsync(() =>
                    Task.FromResult(Vault().TryLoadKeeperRecord(uid, out var full) ? full : null));
                return _held is not null;
            }

            case "diag.echo":
            {
                var plain = _channel.Decrypt(p["secret"], "req|diag.echo|echo");
                try
                {
                    return _channel.Encrypt(plain, "res|diag.echo|echo");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
#endif

            case "engine.shutdown":
                if (_vault is not null) await _vault.DestroyAsync();
                _rpc.Stop();
                return null;

            default:
                throw new RpcException(RpcErrors.MethodNotFound, $"Unknown method '{method}'.");
        }
    }

    private ProtectedVault Vault()
    {
        if (_vault is not null) return _vault;
        var auth = _auth.Connected ?? throw new RpcException(RpcErrors.NotAuthenticated, "Not logged in.");
        var vault = new ProtectedVault(auth, _options.Protect, Cache(auth));
        vault.RemoteChanged += () => _ = OnRemoteChangedAsync(vault);
        return _vault = vault;
    }

    private VaultCache Cache(KeeperSecurity.Authentication.IAuthentication auth) =>
        new(VaultCache.PathFor(_options.DataDirectory, auth.Endpoint.Server, auth.AuthContext.AccountUid));

    private async Task OnRemoteChangedAsync(ProtectedVault vault)
    {
        try
        {
            await vault.SyncAsync();
            await _rpc.NotifyAsync("vault.changed", await vault.ReadAsync(() => (JsonNode)Summary(vault)));
        }
        catch (Exception e)
        {
            Log.Warn($"Push-triggered sync failed: {e.GetType().Name}");
        }
    }

    private static JsonObject Summary(ProtectedVault vault) => new()
    {
        ["records"] = vault.RecordCount,
        ["folders"] = vault.Folders.Count(),
        ["shared_folders"] = vault.SharedFolders.Count(),
    };

    private static JsonObject Tree(ProtectedVault vault)
    {
        var folders = new JsonArray();
        foreach (var f in vault.Folders)
        {
            folders.Add(new JsonObject
            {
                ["uid"] = f.FolderUid,
                ["parent"] = f.ParentUid,
                ["name"] = f.Name,
                ["type"] = f.FolderType.ToString(),
                ["shared_folder_uid"] = f.SharedFolderUid,
                ["records"] = new JsonArray(f.Records.Select(r => (JsonNode?)r).ToArray()),
            });
        }

        // Files attached to another record are shown with that record, not as entries of their own.
        var attached = new HashSet<string>();
        foreach (var r in vault.CachedRecords.OfType<TypedRecord>())
            foreach (var f in r.Fields.Concat(r.Custom).OfType<TypedField<string>>().Where(f => f.FieldName == "fileRef"))
                foreach (var v in f.Values) if (v is not null) attached.Add(v);
        var inFolder = new HashSet<string>(vault.Folders.SelectMany(f => f.Records).Concat(vault.RootFolder.Records));

        var records = new JsonArray();
        foreach (var r in vault.CachedRecords)
        {
            if (r is FileRecord && attached.Contains(r.Uid) && !inFolder.Contains(r.Uid)) continue;
            var meta = RecordMeta(r, vault.SecretRefs(r.Uid));
            meta["attachments"] = Attachments(vault, r);
            records.Add(meta);
        }

        return new JsonObject
        {
            ["root_records"] = new JsonArray(vault.RootFolder.Records.Select(r => (JsonNode?)r).ToArray()),
            ["folders"] = folders,
            ["records"] = records,
        };
    }

    private static JsonArray Attachments(ProtectedVault vault, KeeperRecord r)
    {
        var list = new JsonArray();
        try
        {
            foreach (var a in vault.Attachments(r))
                list.Add(new JsonObject
                {
                    ["id"] = a.Id,
                    ["name"] = a.Name,
                    ["title"] = a.Title,
                    ["size"] = a.Size,
                    ["mime"] = a.MimeType,
                });
        }
        catch (Exception e)
        {
            Log.Warn($"Attachments of a record could not be listed: {e.GetType().Name}");
        }
        return list;
    }

    private static JsonObject RecordMeta(KeeperRecord r, IReadOnlyList<string> secretRefs)
    {
        var meta = new JsonObject
        {
            ["uid"] = r.Uid,
            ["title"] = r.Title,
            ["version"] = r.Version,
            ["owner"] = r.Owner,
            ["shared"] = r.Shared,
            ["modified"] = r.ClientModified.ToUnixTimeSeconds(),
        };

        var fields = new JsonArray();
        var secrets = new JsonArray();
        switch (r)
        {
            case TypedRecord t:
                meta["type"] = t.TypeName;
                for (var i = 0; i < t.Fields.Count; i++)
                    if (RecordStubber.IsPublicStandard(t.Fields[i]))
                        AddField(fields, FieldRef.Standard(i), t.Fields[i], custom: false);
                for (var i = 0; i < t.Custom.Count; i++)
                    if (RecordStubber.IsPublicCustom(t.Custom[i]))
                        AddField(fields, FieldRef.Custom(i), t.Custom[i], custom: true);

                foreach (var reference in secretRefs)
                {
                    if (reference == FieldRef.Notes)
                        secrets.Add(Secret(reference, "note", "Notes", custom: false));
                    else if (FieldRef.TryParseIndex(reference, 'f', out var fi) && fi < t.Fields.Count)
                        AddSecret(secrets, reference, t.Fields[fi], custom: false);
                    else if (FieldRef.TryParseIndex(reference, 'c', out var ci) && ci < t.Custom.Count)
                        AddSecret(secrets, reference, t.Custom[ci], custom: true);
                }
                break;

            case PasswordRecord p:
                meta["type"] = "legacy";
                if (!string.IsNullOrEmpty(p.Login))
                    fields.Add(Public(FieldRef.Login, "login", null, p.Login));
                if (!string.IsNullOrEmpty(p.Link))
                    fields.Add(Public(FieldRef.Url, "url", null, p.Link));
                for (var i = 0; i < p.Custom.Count; i++)
                    if (RecordStubber.IsPublicLegacyCustom(p.Custom[i]))
                        fields.Add(Public(FieldRef.LegacyCustom(i), "text", p.Custom[i].Name, p.Custom[i].Value, custom: true));

                foreach (var reference in secretRefs)
                {
                    secrets.Add(reference switch
                    {
                        FieldRef.Password => Secret(reference, "password", null, custom: false),
                        FieldRef.Notes => Secret(reference, "note", "Notes", custom: false),
                        FieldRef.Totp => Secret(reference, "oneTimeCode", null, custom: false),
                        _ when FieldRef.TryParseIndex(reference, 'x', out var xi) && xi < p.Custom.Count =>
                            Secret(reference, "text", p.Custom[xi].Name, custom: true),
                        _ => Secret(reference, "text", reference, custom: true),
                    });
                }
                break;

            case FileRecord fr:
                meta["type"] = "file";
                meta["file_name"] = fr.Name;
                meta["file_size"] = fr.FileSize;
                break;

            case ApplicationRecord:
                meta["type"] = "application";
                break;
        }

        meta["fields"] = fields;
        meta["secrets"] = secrets;
        return meta;
    }

    // A key pair is two values: the public key is shown, the private key is treated like a password.
    private static void AddSecret(JsonArray secrets, string reference, ITypedField f, bool custom)
    {
        if (f.FieldName == "keyPair")
        {
            var label = string.IsNullOrEmpty(f.FieldLabel) ? null : f.FieldLabel + " ";
            secrets.Add(Secret(reference + "." + FieldRef.PublicKey, "publicKey", label + "Public key", custom));
            secrets.Add(Secret(reference + "." + FieldRef.PrivateKey, "privateKey", label + "Private key", custom));
            return;
        }
        secrets.Add(Secret(reference, f.FieldName, f.FieldLabel, custom));
    }

    private static JsonObject Secret(string reference, string type, string? label, bool custom) => new()
    {
        ["ref"] = reference,
        ["type"] = type,
        ["label"] = label,
        ["custom"] = custom,
    };

    private static JsonObject Public(string reference, string type, string? label, string? value, bool custom = false) => new()
    {
        ["ref"] = reference,
        ["type"] = type,
        ["label"] = label,
        ["custom"] = custom,
        ["values"] = new JsonArray(value),
    };

    private static void AddField(JsonArray fields, string reference, ITypedField f, bool custom)
    {
        if (f.Count == 0) return;
        var values = new JsonArray();
        for (var i = 0; i < f.Count; i++)
        {
            values.Add(f.GetValueAt(i) switch
            {
                null => null,
                string s => JsonValue.Create(s),
                var o => JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(o, o.GetType())),
            });
        }

        fields.Add(new JsonObject
        {
            ["ref"] = reference,
            ["type"] = f.FieldName,
            ["label"] = f.FieldLabel,
            ["custom"] = custom,
            ["values"] = values,
        });
    }

    private static RecordPath[] Paths(JsonObject p) =>
        (p["records"] as JsonArray ?? throw new RpcException(RpcErrors.InvalidParams, "Missing 'records'."))
        .OfType<JsonObject>()
        .Select(r => new RecordPath { RecordUid = Str(r, "uid"), FolderUid = (string?)r["folder"] ?? "" })
        .ToArray();

        private static string Str(JsonObject p, string name) =>
        (string?)p[name] ?? throw new RpcException(RpcErrors.InvalidParams, $"Missing '{name}'.");
}
