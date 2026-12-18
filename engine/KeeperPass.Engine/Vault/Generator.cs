using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using KeeperSecurity.Utils;

namespace KeeperPass.Engine.Vault;

/// <summary>Password and passphrase generator (spec §6.2).</summary>
internal static class Generator
{
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{};:,.?/~";
    private const string LookAlikes = "Il1O0o|`'\"";

    public static string Generate(JsonObject o)
    {
        if ((string?)o["mode"] == "passphrase")
            return PassphraseGenerator.GeneratePassphrase(new PassphraseGenerationOptions
            {
                WordCount = Math.Clamp((int?)o["words"] ?? 5, 5, 9),
                Separator = (string?)o["separator"] ?? "-",
                UseCaps = (bool?)o["capitalize"] ?? true,
                UseDigits = (bool?)o["number"] ?? true,
            });

        var length = Math.Clamp((int?)o["length"] ?? 20, 4, 256);
        var exclude = ((bool?)o["exclude_lookalikes"] ?? false) ? LookAlikes : "";
        var custom = (string?)o["symbols"];
        var sets = new List<string>();
        if ((bool?)o["lower"] ?? true) sets.Add(Lower);
        if ((bool?)o["upper"] ?? true) sets.Add(Upper);
        if ((bool?)o["digits"] ?? true) sets.Add(Digits);
        if ((bool?)o["symbols_enabled"] ?? true) sets.Add(string.IsNullOrEmpty(custom) ? Symbols : custom);
        sets = sets.Select(s => new string(s.Where(c => !exclude.Contains(c)).Distinct().ToArray()))
            .Where(s => s.Length > 0).ToList();
        if (sets.Count == 0) throw new ArgumentException("Choose at least one character set.");

        // At least one character from every chosen set, the rest from all of them, then shuffle.
        var all = string.Concat(sets);
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            var pool = i < sets.Count ? sets[i] : all;
            chars[i] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
        }
        for (var i = length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        var result = new string(chars);
        Array.Clear(chars);
        return result;
    }
}
