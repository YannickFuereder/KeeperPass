namespace KeeperPass.Engine;

/// <summary>Diagnostics go to stderr; stdout is reserved for JSON-RPC. Never log secret values.</summary>
internal static class Log
{
    private static readonly TextWriter Err = TextWriter.Synchronized(new StreamWriter(Console.OpenStandardError()) { AutoFlush = true });

    public static void Info(string message) => Write("INFO", message);
    public static void Warn(string message) => Write("WARN", message);
    public static void Error(string message) => Write("ERROR", message);

    private static void Write(string level, string message) =>
        Err.WriteLine($"{DateTime.UtcNow:HH:mm:ss.fff} {level} {message}");
}
