using KeeperPass.Engine;
using KeeperPass.Engine.Ipc;
using KeeperPass.Engine.Security;

var protect = true;
var harden = true;
#if DEBUG
if (args.Contains("--unprotected"))
{
    protect = false;
    Log.Warn("Running UNPROTECTED (debug baseline for memory tests).");
}
if (args.Contains("--no-harden"))
{
    harden = false;
    Log.Warn("Process hardening disabled.");
}
#endif

if (harden)
    ProcessHardening.Apply();

var dataDirectory = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KeeperPass");

var rpcOut = Console.OpenStandardOutput();
var rpcIn = Console.OpenStandardInput();
Console.SetOut(Console.Error);

var server = new RpcServer(rpcIn, rpcOut);
var host = new EngineHost(server, new EngineOptions(protect, dataDirectory));

Log.Info($"Engine started, pid {Environment.ProcessId}, protected={protect}");
await server.RunAsync(host.HandleAsync);
Log.Info("Engine stopped");
