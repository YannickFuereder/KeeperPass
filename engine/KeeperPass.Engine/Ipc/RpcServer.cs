using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace KeeperPass.Engine.Ipc;

internal static class RpcErrors
{
    public const int ParseError = -32700;
    public const int InvalidRequest = -32600;
    public const int MethodNotFound = -32601;
    public const int InvalidParams = -32602;
    public const int InternalError = -32603;

    public const int NotInitialized = 1001;
    public const int NotAuthenticated = 1002;
    public const int WrongState = 1003;
    public const int NotFound = 1004;
    public const int KeeperError = 1005;
}

internal sealed class RpcException(int code, string message) : Exception(message)
{
    public int Code { get; } = code;
}

/// <summary>
/// JSON-RPC 2.0, one JSON object per line, over the process's stdin/stdout.
/// Requests are handled concurrently; the engine serializes vault access itself.
/// </summary>
internal sealed class RpcServer
{
    public delegate Task<JsonNode?> Handler(string method, JsonObject parameters, CancellationToken ct);

    private readonly Stream _input;
    private readonly Stream _output;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly CancellationTokenSource _shutdown = new();

    public RpcServer(Stream input, Stream output)
    {
        _input = input;
        _output = output;
    }

    public void Stop() => _shutdown.Cancel();

    public async Task RunAsync(Handler handler)
    {
        using var reader = new StreamReader(_input, new UTF8Encoding(false));
        var inflight = new List<Task>();
        var stopped = Task.Delay(Timeout.Infinite, _shutdown.Token);
        while (!_shutdown.IsCancellationRequested)
        {
            // Reads from an anonymous pipe ignore cancellation, so race the read against shutdown.
            var read = reader.ReadLineAsync();
            if (await Task.WhenAny(read, stopped) != read) break;

            var line = await read;
            if (line is null) break;
            if (string.IsNullOrWhiteSpace(line)) continue;

            inflight.RemoveAll(t => t.IsCompleted);
            inflight.Add(Task.Run(() => DispatchAsync(line, handler)));
        }

        await Task.WhenAll(inflight);
    }

    public Task NotifyAsync(string method, JsonNode? parameters) =>
        WriteAsync(new JsonObject { ["jsonrpc"] = "2.0", ["method"] = method, ["params"] = parameters });

    private async Task DispatchAsync(string line, Handler handler)
    {
        JsonNode? id = null;
        try
        {
            if (JsonNode.Parse(line) is not JsonObject request)
                throw new RpcException(RpcErrors.InvalidRequest, "Request must be an object.");

            id = request["id"]?.DeepClone();
            var method = (string?)request["method"] ?? throw new RpcException(RpcErrors.InvalidRequest, "Missing method.");
            var parameters = request["params"] as JsonObject ?? new JsonObject();

            var result = await handler(method, parameters, _shutdown.Token);
            if (id is not null)
                await WriteAsync(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result });
        }
        catch (Exception e)
        {
            var (code, message) = e switch
            {
                RpcException r => (r.Code, r.Message),
                JsonException => (RpcErrors.ParseError, "Parse error."),
                KeeperSecurity.Authentication.KeeperApiException k => (RpcErrors.KeeperError, $"{k.Code}: {k.Message}"),
                _ => (RpcErrors.InternalError, e.GetType().Name),
            };
            if (e is not RpcException) Log.Error($"Request failed: {e.GetType().Name}: {e.Message}");

            await WriteAsync(new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = id,
                ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
            });
        }
    }

    private async Task WriteAsync(JsonObject message)
    {
        var bytes = Encoding.UTF8.GetBytes(message.ToJsonString() + "\n");
        await _writeLock.WaitAsync();
        try
        {
            await _output.WriteAsync(bytes);
            await _output.FlushAsync();
        }
        finally
        {
            _writeLock.Release();
        }
    }
}
