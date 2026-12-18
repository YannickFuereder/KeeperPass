using System.Text.Json.Nodes;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Vault;

/// <summary>
/// Converts full records to and from the editor's JSON shape.
/// A field is <c>{type, label, values}</c>. A value is a string, number or bool, or for structured
/// types (host, name, keyPair, …) an object of element name → string.
/// </summary>
internal static class RecordJson
{
    // ---- schema

    public static JsonObject Schema(IVaultData vault)
    {
        var types = new JsonArray();
        foreach (var rt in vault.RecordTypes.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            var fields = new JsonArray();
            foreach (var f in rt.Fields)
                fields.Add(new JsonObject
                {
                    ["type"] = f.FieldName,
                    ["label"] = string.IsNullOrEmpty(f.FieldLabel) ? null : f.FieldLabel,
                    ["required"] = f.Required,
                });
            types.Add(new JsonObject
            {
                ["name"] = rt.Name,
                ["description"] = rt.Description,
                ["scope"] = rt.Scope.ToString(),
                ["fields"] = fields,
            });
        }

        var fieldTypes = new JsonObject();
        foreach (var rf in RecordTypesConstants.RecordFields)
            fieldTypes[rf.Name] = Describe(rf.Type.Type);

        return new JsonObject { ["record_types"] = types, ["field_types"] = fieldTypes };
    }

    private static JsonObject Describe(Type valueType)
    {
        if (valueType == typeof(string)) return new JsonObject { ["kind"] = "string" };
        if (valueType == typeof(long) || valueType == typeof(int)) return new JsonObject { ["kind"] = "number" };
        if (valueType == typeof(bool)) return new JsonObject { ["kind"] = "bool" };
        if (typeof(IFieldTypeSerialize).IsAssignableFrom(valueType)
            && Activator.CreateInstance(valueType) is IFieldTypeSerialize sample)
            return new JsonObject
            {
                ["kind"] = "complex",
                ["elements"] = new JsonArray(sample.Elements.Select(e => (JsonNode?)e).ToArray()),
            };
        return new JsonObject { ["kind"] = "string" };
    }

    // ---- full record → JSON

    public static JsonObject Serialize(KeeperRecord record) => record switch
    {
        TypedRecord t => new JsonObject
        {
            ["kind"] = "typed",
            ["uid"] = t.Uid,
            ["type"] = t.TypeName,
            ["title"] = t.Title,
            ["notes"] = t.Notes,
            ["fields"] = new JsonArray(t.Fields.Select(f => (JsonNode?)Field(f)).ToArray()),
            ["custom"] = new JsonArray(t.Custom.Select(f => (JsonNode?)Field(f)).ToArray()),
        },
        PasswordRecord p => new JsonObject
        {
            ["kind"] = "legacy",
            ["uid"] = p.Uid,
            ["title"] = p.Title,
            ["login"] = p.Login,
            ["password"] = p.Password,
            ["url"] = p.Link,
            ["totp"] = p.Totp,
            ["notes"] = p.Notes,
            ["custom"] = new JsonArray(p.Custom.Select(c => (JsonNode?)new JsonObject
            {
                ["name"] = c.Name,
                ["value"] = c.Value,
            }).ToArray()),
        },
        _ => throw new InvalidOperationException("This kind of record cannot be edited."),
    };

    private static JsonObject Field(ITypedField f)
    {
        var values = new JsonArray();
        for (var i = 0; i < f.Count; i++) values.Add(Value(f.GetValueAt(i)));
        return new JsonObject
        {
            ["type"] = f.FieldName,
            ["label"] = string.IsNullOrEmpty(f.FieldLabel) ? null : f.FieldLabel,
            ["values"] = values,
        };
    }

    private static JsonNode? Value(object? v) => v switch
    {
        null => null,
        string s => JsonValue.Create(s),
        long l => JsonValue.Create(l),
        int i => JsonValue.Create(i),
        bool b => JsonValue.Create(b),
        IFieldTypeSerialize c => new JsonObject(c.Elements.Zip(c.ElementValues)
            .Select(x => KeyValuePair.Create(x.First, (JsonNode?)JsonValue.Create(x.Second)))),
        _ => JsonValue.Create(v.ToString()),
    };

    // ---- JSON → record

    public static KeeperRecord Create(JsonObject data)
    {
        if ((string?)data["kind"] == "legacy")
        {
            var p = new PasswordRecord();
            Apply(p, data);
            return p;
        }

        var t = new TypedRecord(Required(data, "type"));
        Apply(t, data);
        return t;
    }

    public static void Apply(KeeperRecord record, JsonObject data)
    {
        switch (record)
        {
            case TypedRecord t:
                t.Title = (string?)data["title"] ?? "";
                t.Notes = NullIfEmpty((string?)data["notes"]);
                if (data["type"] is not null) t.TypeName = Required(data, "type");
                t.Fields.Clear();
                foreach (var f in Fields(data["fields"])) t.Fields.Add(f);
                t.Custom.Clear();
                foreach (var f in Fields(data["custom"])) t.Custom.Add(f);
                break;

            case PasswordRecord p:
                p.Title = (string?)data["title"] ?? "";
                p.Login = NullIfEmpty((string?)data["login"]);
                p.Password = NullIfEmpty((string?)data["password"]);
                p.Link = NullIfEmpty((string?)data["url"]);
                p.Totp = NullIfEmpty((string?)data["totp"]);
                p.Notes = NullIfEmpty((string?)data["notes"]);
                p.Custom.Clear();
                foreach (var c in (data["custom"] as JsonArray ?? []).OfType<JsonObject>())
                {
                    var name = (string?)c["name"];
                    if (!string.IsNullOrEmpty(name)) p.SetCustomField(name, (string?)c["value"] ?? "");
                }
                break;

            default:
                throw new InvalidOperationException("This kind of record cannot be edited.");
        }
    }

    private static IEnumerable<ITypedField> Fields(JsonNode? node)
    {
        foreach (var o in (node as JsonArray ?? []).OfType<JsonObject>())
        {
            var type = Required(o, "type");
            var field = VaultDataExtensions.CreateTypedField(type, NullIfEmpty((string?)o["label"]));
            var valueType = field.GetType().IsGenericType ? field.GetType().GetGenericArguments()[0] : typeof(string);

            foreach (var v in o["values"] as JsonArray ?? [])
            {
                if (v is null) continue;
                if (v is JsonObject elements)
                {
                    if (field.AppendValue() is not IFieldTypeSerialize complex) continue;
                    foreach (var (name, value) in elements)
                        complex.SetElementValue(name, value?.ToString() ?? "");
                    continue;
                }

                var converted = Convert(v, valueType);
                if (converted is null) continue;
                field.AppendValue();
                field.SetValueAt(field.Count - 1, converted);
            }

            yield return field;
        }
    }

    private static object? Convert(JsonNode v, Type target)
    {
        if (target == typeof(string))
        {
            var s = v.GetValueKind() == System.Text.Json.JsonValueKind.String ? v.GetValue<string>() : v.ToJsonString();
            return string.IsNullOrEmpty(s) ? null : s;
        }
        if (target == typeof(long)) return long.TryParse(v.ToString(), out var l) ? l : null;
        if (target == typeof(int)) return int.TryParse(v.ToString(), out var i) ? i : null;
        if (target == typeof(bool)) return bool.TryParse(v.ToString(), out var b) ? b : null;
        return null;
    }

    private static string Required(JsonObject o, string name) =>
        (string?)o[name] is { Length: > 0 } s ? s : throw new ArgumentException($"Missing '{name}'.");

    private static string? NullIfEmpty(string? s) => string.IsNullOrEmpty(s) ? null : s;
}
