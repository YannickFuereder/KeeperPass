using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Vault;

/// <summary>
/// Decides which field values may stay in the SDK's record cache, and strips everything else.
/// Allow-list, not deny-list: a field type we do not know is treated as secret.
/// </summary>
internal static class RecordStubber
{
    public const string MetaPrefix = "keeperpass:";

    private static readonly HashSet<string> StandardFieldTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "login", "url", "host", "email", "name", "phone",
        "fileRef", "addressRef", "cardRef",
        "date", "birthDate", "expirationDate",
        "text",
    };

    // Custom fields are free-form, so "text" is not trusted there.
    private static readonly HashSet<string> CustomFieldTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "login", "url", "host", "email", "name", "phone",
    };

    public static bool IsPublicStandard(ITypedField f) =>
        StandardFieldTypes.Contains(f.FieldName) && !RecordSecurity.IsSensitive(f);

    public static bool IsPublicCustom(ITypedField f) =>
        IsMeta(f.FieldLabel) || (CustomFieldTypes.Contains(f.FieldName) && !RecordSecurity.IsSensitive(f));

    public static bool IsPublicLegacyCustom(CustomField c) => IsMeta(c.Name);

    private static bool IsMeta(string? label) =>
        label is not null && label.StartsWith(MetaPrefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Removes secret values from a cached record and returns how many were removed.
    /// The references of fields that had a value are added to <paramref name="present"/>.
    /// </summary>
    public static int Strip(KeeperRecord record, List<string>? present = null)
    {
        var removed = 0;
        switch (record)
        {
            case TypedRecord t:
                if (t.Notes is not null) { t.Notes = null; removed++; present?.Add(FieldRef.Notes); }
                for (var i = 0; i < t.Fields.Count; i++)
                    if (!IsPublicStandard(t.Fields[i])) removed += Clear(t.Fields[i], present, FieldRef.Standard(i));
                for (var i = 0; i < t.Custom.Count; i++)
                    if (!IsPublicCustom(t.Custom[i])) removed += Clear(t.Custom[i], present, FieldRef.Custom(i));
                break;

            case PasswordRecord p:
                if (p.Password is not null) { p.Password = null; removed++; present?.Add(FieldRef.Password); }
                if (p.Notes is not null) { p.Notes = null; removed++; present?.Add(FieldRef.Notes); }
                if (p.Totp is not null) { p.Totp = null; removed++; present?.Add(FieldRef.Totp); }
                for (var i = 0; i < p.Custom.Count; i++)
                {
                    var c = p.Custom[i];
                    if (IsPublicLegacyCustom(c) || c.Value is null) continue;
                    c.Value = null;
                    removed++;
                    present?.Add(FieldRef.LegacyCustom(i));
                }
                break;
        }

        return removed;
    }

    /// <summary>Counts secret values still present. Used to verify stubbing.</summary>
    public static int CountSecrets(KeeperRecord record) => record switch
    {
        TypedRecord t =>
            (t.Notes is null ? 0 : 1)
            + t.Fields.Where(f => !IsPublicStandard(f)).Sum(f => f.Count)
            + t.Custom.Where(f => !IsPublicCustom(f)).Sum(f => f.Count),
        PasswordRecord p =>
            (p.Password is null ? 0 : 1) + (p.Notes is null ? 0 : 1) + (p.Totp is null ? 0 : 1)
            + p.Custom.Count(c => !IsPublicLegacyCustom(c) && c.Value is not null),
        _ => 0,
    };

    private static int Clear(ITypedField f, List<string>? present, string reference)
    {
        var n = f.Count;
        if (n > 0) present?.Add(reference);
        for (var i = n - 1; i >= 0; i--) f.DeleteValueAt(i);
        return n;
    }
}

/// <summary>
/// Stable references to a field within one record version: "f3" = Fields[3], "c1" = Custom[1],
/// "x0" = legacy custom[0], and "notes" / "password" / "totp" / "login" / "url".
/// </summary>
internal static class FieldRef
{
    public const string Notes = "notes";
    public const string Password = "password";
    public const string Totp = "totp";
    public const string Login = "login";
    public const string Url = "url";

    public const string PublicKey = "public";
    public const string PrivateKey = "private";

    public static string Standard(int index) => "f" + index;

    /// <summary>Splits "f3.private" into "f3" and "private". Returns null if there is no part.</summary>
    public static string? SplitPart(ref string reference)
    {
        var dot = reference.IndexOf('.');
        if (dot < 0) return null;
        var part = reference[(dot + 1)..];
        reference = reference[..dot];
        return part;
    }
    public static string Custom(int index) => "c" + index;
    public static string LegacyCustom(int index) => "x" + index;

    public static bool TryParseIndex(string reference, char kind, out int index)
    {
        index = -1;
        return reference.Length > 1 && reference[0] == kind && int.TryParse(reference.AsSpan(1), out index) && index >= 0;
    }
}
