using System.Text;
using System.Text.Json.Nodes;
using KeeperPass.Engine.Ipc;
using KeeperPass.Engine.Security;
using KeeperSecurity.Authentication;
using KeeperSecurity.Authentication.Sync;
using KeeperSecurity.Configuration;

namespace KeeperPass.Engine.Auth;

/// <summary>
/// Drives the SDK's AuthSync step machine and describes each step as JSON for the UI.
/// Asynchronous step changes (push approvals, SSO data key) are reported via <see cref="StepChanged"/>.
/// </summary>
internal sealed class AuthService : IAuthSyncCallback
{
    private readonly string _configPath;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private AuthSync? _auth;
    private bool _enablePersistentLogin;

    public AuthService(string configPath)
    {
        _configPath = configPath;
    }

    public event Action<JsonObject>? StepChanged;

    public AuthSync? Connected => _auth is { Step: ConnectedStep } a && a.IsAuthenticated() ? a : null;

    public (string? Username, string? Server) LastLogin()
    {
        var configuration = new JsonConfigurationStorage(new DpapiConfigurationLoader(_configPath)).Get();
        return (configuration.LastLogin, configuration.LastServer);
    }

    public async Task<JsonObject> StartAsync(string username, string? server, bool resume, bool persistentLogin)
    {
        await _lock.WaitAsync();
        try
        {
            _auth?.Cancel();
            var storage = new JsonConfigurationStorage(new DpapiConfigurationLoader(_configPath));
            if (!string.IsNullOrWhiteSpace(server))
            {
                var configuration = storage.Get();
                configuration.LastServer = server.Trim();
                storage.Put(configuration);
            }

            _enablePersistentLogin = persistentLogin;
            _auth = new AuthSync(storage)
            {
                ResumeSession = resume,
                UsePushNotifications = true,
                BiometricLoginProvider = null,
                UiCallback = this,
            };
            await _auth.Login(username);
            return await DescribeAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Applies a user action to the current step. <paramref name="secret"/> is the decrypted secret
    /// input (master password, SSO token) for actions that need one; it is zeroed here.
    /// </summary>
    public async Task<JsonObject> SubmitAsync(string action, JsonObject p, byte[]? secret)
    {
        await _lock.WaitAsync();
        try
        {
            var auth = _auth ?? throw new RpcException(RpcErrors.WrongState, "Login not started.");
            var step = auth.Step;
            switch (action, step)
            {
                case ("password", PasswordStep ps):
                    await ps.VerifyPassword(TakeString(secret));
                    break;

                case ("device.push", DeviceApprovalStep ds):
                    await ds.SendPush(ParseEnum<DeviceApprovalChannel>(p, "channel"));
                    break;
                case ("device.code", DeviceApprovalStep ds):
                    await ds.SendCode(ParseEnum<DeviceApprovalChannel>(p, "channel"), Str(p, "code"));
                    break;
                case ("device.resume", DeviceApprovalStep ds):
                    await ds.Resume();
                    break;

                case ("2fa.push", TwoFactorStep ts):
                    await ts.SendPush(ParseEnum<TwoFactorPushAction>(p, "push_action"));
                    break;
                case ("2fa.code", TwoFactorStep ts):
                    if (p["duration"] is not null) ts.Duration = ParseEnum<TwoFactorDuration>(p, "duration");
                    await ts.SendCode(ParseEnum<TwoFactorChannel>(p, "channel"), Str(p, "code"));
                    break;
                case ("2fa.resume", TwoFactorStep ts):
                    await ts.Resume();
                    break;

                case ("sso.token", SsoTokenStep ss):
                    await ss.SetSsoToken(TakeString(secret));
                    break;
                case ("sso.password", SsoTokenStep ss):
                    await ss.LoginWithPassword();
                    break;

                case ("datakey.request", SsoDataKeyStep dk):
                    await dk.RequestDataKey(ParseEnum<DataKeyShareChannel>(p, "channel"));
                    break;
                case ("datakey.resume", SsoDataKeyStep dk):
                    await dk.Resume();
                    break;

                default:
                    throw new RpcException(RpcErrors.WrongState,
                        $"Action '{action}' is not valid in state '{StateName(step)}'.");
            }

            return await DescribeAsync();
        }
        finally
        {
            if (secret is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
            _lock.Release();
        }
    }

    public void Cancel()
    {
        _auth?.Cancel();
    }

    public async Task LogoutAsync()
    {
        var auth = _auth;
        _auth = null;
        if (auth is null) return;
        try
        {
            await auth.Logout();
        }
        catch (Exception e)
        {
            Log.Warn($"Logout: {e.GetType().Name}");
        }
    }

    void IAuthSyncCallback.OnNextStep()
    {
        var auth = _auth;
        if (auth is null) return;
        _ = Task.Run(async () =>
        {
            try
            {
                StepChanged?.Invoke(await DescribeAsync());
            }
            catch (Exception e)
            {
                Log.Warn($"Step notification failed: {e.GetType().Name}");
            }
        });
    }

    private async Task<JsonObject> DescribeAsync()
    {
        var auth = _auth;
        if (auth is null) return new JsonObject { ["state"] = "not_connected" };

        var step = auth.Step;
        var result = new JsonObject { ["state"] = StateName(step) };
        switch (step)
        {
            case DeviceApprovalStep ds:
                result["channels"] = Names(ds.Channels);
                result["default_channel"] = ds.DefaultChannel.ToString();
                break;

            case TwoFactorStep ts:
                var channels = new JsonArray();
                foreach (var c in ts.Channels ?? [])
                {
                    channels.Add(new JsonObject
                    {
                        ["channel"] = c.ToString(),
                        ["is_code"] = ts.IsCodeChannel(c),
                        ["phone"] = ts.GetPhoneNumber(c),
                        ["push_actions"] = Names(ts.GetChannelPushActions(c)),
                    });
                }

                result["channels"] = channels;
                result["default_channel"] = ts.DefaultChannel.ToString();
                result["duration"] = ts.Duration.ToString();
                result["durations"] = Names(Enum.GetValues<TwoFactorDuration>());
                break;

            case SsoTokenStep ss:
                result["sso_login_url"] = ss.SsoLoginUrl;
                result["login_as_user"] = ss.LoginAsUser;
                result["is_cloud_sso"] = ss.IsCloudSso;
                break;

            case SsoDataKeyStep dk:
                result["channels"] = Names(dk.Channels);
                break;

            case ErrorStep es:
                result["code"] = es.Code;
                result["message"] = es.Message;
                break;

            case ConnectedStep:
                result["username"] = auth.Username;
                if (_enablePersistentLogin)
                {
                    _enablePersistentLogin = false;
                    result["persistent_login"] = await SetupPersistentLoginAsync(auth);
                }
                break;
        }

        return result;
    }

    private static async Task<string> SetupPersistentLoginAsync(AuthSync auth)
    {
        try
        {
            var summary = await auth.LoadAccountSummary();
            var restricted = summary.Enforcements?.Booleans?
                .FirstOrDefault(x => x.Key == "restrict_persistent_login")?.Value ?? false;
            if (restricted) return "restricted";

            var device = summary.Devices.FirstOrDefault(d => d.EncryptedDeviceToken.SequenceEqual(auth.DeviceToken));
            if (device is { EncryptedDataKeyPresent: false })
                await auth.RegisterDataKeyForDevice(device);

            if (!summary.Settings.PersistentLogin)
                await auth.SetSessionParameter("persistent_login", "1");

            return "enabled";
        }
        catch (Exception e)
        {
            Log.Warn($"Persistent login setup failed: {e.GetType().Name}: {e.Message}");
            return "failed";
        }
    }

    private static string StateName(AuthStep? step) => step switch
    {
        ReadyToLoginStep => "ready",
        DeviceApprovalStep => "device_approval",
        TwoFactorStep => "two_factor",
        PasswordStep => "password",
        AccountRecoveryStep => "account_recovery",
        SsoTokenStep => "sso_token",
        SsoDataKeyStep => "sso_data_key",
        ConnectedStep => "connected",
        ErrorStep => "error",
        RestrictedConnectionStep => "restricted",
        _ => "unknown",
    };

    private static JsonArray Names<T>(IEnumerable<T>? values) where T : struct, Enum =>
        new((values ?? []).Select(v => (JsonNode?)JsonValue.Create(v.ToString())).ToArray());

    private static string Str(JsonObject p, string name) =>
        (string?)p[name] ?? throw new RpcException(RpcErrors.InvalidParams, $"Missing '{name}'.");

    private static T ParseEnum<T>(JsonObject p, string name) where T : struct, Enum =>
        System.Enum.TryParse<T>(Str(p, name), ignoreCase: true, out var value)
            ? value
            : throw new RpcException(RpcErrors.InvalidParams, $"Invalid '{name}'.");

    // The SDK only accepts strings here; the managed copy is unavoidable (SPEC §4.2.6).
    private static string TakeString(byte[]? secret) =>
        secret is null
            ? throw new RpcException(RpcErrors.InvalidParams, "Missing secret.")
            : Encoding.UTF8.GetString(secret);
}
