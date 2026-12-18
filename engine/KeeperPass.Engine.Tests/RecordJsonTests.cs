using System.Text.Json.Nodes;
using KeeperPass.Engine.Vault;
using KeeperSecurity.Vault;
using Xunit;

namespace KeeperPass.Engine.Tests;

public class RecordJsonTests
{
    private static JsonObject Sample() => JsonNode.Parse("""
        {
          "kind": "typed", "type": "sshKeys", "title": "Server", "notes": "line1\nline2",
          "fields": [
            { "type": "login", "values": ["root"] },
            { "type": "password", "values": ["s3cret!"] },
            { "type": "host", "values": [{ "hostName": "10.0.0.1", "port": "22" }] },
            { "type": "keyPair", "values": [{ "publicKey": "ssh-ed25519 AAAA", "privateKey": "-----BEGIN-----" }] },
            { "type": "date", "values": [1700000000000] },
            { "type": "oneTimeCode", "values": [] }
          ],
          "custom": [ { "type": "text", "label": "Env", "values": ["prod"] } ]
        }
        """)!.AsObject();

    [Fact]
    public void Typed_record_round_trips()
    {
        var record = (TypedRecord)RecordJson.Create(Sample());
        Assert.Equal("sshKeys", record.TypeName);
        Assert.Equal(6, record.Fields.Count);

        var json = RecordJson.Serialize(record);
        Assert.Equal("Server", (string?)json["title"]);
        Assert.Equal("line1\nline2", (string?)json["notes"]);
        var fields = json["fields"]!.AsArray();
        Assert.Equal("root", (string?)fields[0]!["values"]![0]);
        Assert.Equal("s3cret!", (string?)fields[1]!["values"]![0]);
        Assert.Equal("10.0.0.1", (string?)fields[2]!["values"]![0]!["hostName"]);
        Assert.Equal("22", (string?)fields[2]!["values"]![0]!["port"]);
        Assert.Equal("-----BEGIN-----", (string?)fields[3]!["values"]![0]!["privateKey"]);
        Assert.Equal(1700000000000L, (long?)fields[4]!["values"]![0]);
        Assert.Empty(fields[5]!["values"]!.AsArray());
        Assert.Equal("Env", (string?)json["custom"]![0]!["label"]);
    }

    [Fact]
    public void Apply_replaces_fields()
    {
        var record = (TypedRecord)RecordJson.Create(Sample());
        var update = Sample();
        update["title"] = "Renamed";
        update["fields"]![1]!["values"] = new JsonArray("changed");
        RecordJson.Apply(record, update);
        Assert.Equal("Renamed", record.Title);
        Assert.Equal("changed", record.Fields[1].GetValueAt(0));
        Assert.Equal(6, record.Fields.Count);
    }

    [Fact]
    public void Legacy_record_round_trips()
    {
        var data = JsonNode.Parse("""
            { "kind": "legacy", "title": "Old", "login": "u", "password": "p", "url": "https://x",
              "custom": [ { "name": "pin", "value": "1234" } ] }
            """)!.AsObject();
        var json = RecordJson.Serialize(RecordJson.Create(data));
        Assert.Equal("p", (string?)json["password"]);
        Assert.Equal("1234", (string?)json["custom"]![0]!["value"]);
    }

    [Fact]
    public void Generator_respects_sets()
    {
        var pw = Generator.Generate(new JsonObject { ["length"] = 40, ["symbols_enabled"] = false, ["exclude_lookalikes"] = true });
        Assert.Equal(40, pw.Length);
        Assert.All(pw, c => Assert.True(char.IsLetterOrDigit(c)));
        Assert.DoesNotContain('l', pw);
        Assert.DoesNotContain('0', pw);
        Assert.Contains(pw, char.IsDigit);

        var phrase = Generator.Generate(new JsonObject { ["mode"] = "passphrase", ["words"] = 6, ["separator"] = "_" });
        Assert.True(phrase.Split('_').Length >= 6);
    }
}
