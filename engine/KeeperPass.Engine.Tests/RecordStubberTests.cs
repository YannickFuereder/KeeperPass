using KeeperPass.Engine.Vault;
using KeeperSecurity.Vault;

namespace KeeperPass.Engine.Tests;

public class RecordStubberTests
{
    private static TypedField<T> Field<T>(string type, string? label, params T[] values)
    {
        var f = new TypedField<T>(type, label);
        f.Values.AddRange(values);
        return f;
    }

    private static TypedRecord LoginRecord()
    {
        var r = new TypedRecord("serverCredentials") { Title = "srv01", Notes = "root pw is in the drawer" };
        r.Fields.Add(Field("login", null, "admin"));
        r.Fields.Add(Field("password", null, "S3cret!"));
        r.Fields.Add(Field("host", null, new FieldTypeHost { HostName = "10.0.4.12", Port = "3389" }));
        r.Fields.Add(Field("oneTimeCode", null, "otpauth://totp/x?secret=ABC"));
        r.Fields.Add(Field("text", "Environment", "prod"));
        r.Fields.Add(Field("text", "Secret", "hidden"));
        r.Fields.Add(Field("secret", null, "hidden2"));
        r.Fields.Add(Field("someFutureType", null, "unknown"));
        r.Custom.Add(Field("text", "API token", "tok_123"));
        r.Custom.Add(Field("text", "Notes about server", "free text"));
        r.Custom.Add(Field("url", "Admin console", "https://srv01/admin"));
        r.Custom.Add(Field("text", "keeperpass:autotype", "{USERNAME}{TAB}{PASSWORD}{ENTER}"));
        return r;
    }

    [Fact]
    public void Strip_TypedRecord_KeepsOnlyPublicFields()
    {
        var r = LoginRecord();

        var removed = RecordStubber.Strip(r);

        Assert.True(removed > 0);
        Assert.Null(r.Notes);
        Assert.Equal(0, RecordStubber.CountSecrets(r));

        int Count(IEnumerable<ITypedField> fields, string type, string? label = null) =>
            fields.First(f => f.FieldName == type && (label is null || f.FieldLabel == label)).Count;

        Assert.Equal(1, Count(r.Fields, "login"));
        Assert.Equal(1, Count(r.Fields, "host"));
        Assert.Equal(1, Count(r.Fields, "text", "Environment"));
        Assert.Equal(0, Count(r.Fields, "password"));
        Assert.Equal(0, Count(r.Fields, "oneTimeCode"));
        Assert.Equal(0, Count(r.Fields, "text", "Secret"));
        Assert.Equal(0, Count(r.Fields, "secret"));
        Assert.Equal(0, Count(r.Fields, "someFutureType"));

        Assert.Equal(0, Count(r.Custom, "text", "API token"));
        Assert.Equal(0, Count(r.Custom, "text", "Notes about server"));
        Assert.Equal(1, Count(r.Custom, "url", "Admin console"));
        Assert.Equal(1, Count(r.Custom, "text", "keeperpass:autotype"));
    }

    [Fact]
    public void Strip_LegacyRecord_RemovesPasswordNotesTotpAndCustom()
    {
        var r = new PasswordRecord
        {
            Title = "legacy",
            Login = "bob",
            Link = "https://example.com",
            Password = "pw",
            Notes = "n",
            Totp = "otpauth://totp/x?secret=ABC",
        };
        r.Custom.Add(new CustomField { Name = "PIN", Value = "1234" });
        r.Custom.Add(new CustomField { Name = "keeperpass:url-override", Value = "plugin:rdp/connect" });

        RecordStubber.Strip(r);

        Assert.Equal("bob", r.Login);
        Assert.Equal("https://example.com", r.Link);
        Assert.Null(r.Password);
        Assert.Null(r.Notes);
        Assert.Null(r.Totp);
        Assert.Null(r.Custom[0].Value);
        Assert.Equal("plugin:rdp/connect", r.Custom[1].Value);
        Assert.Equal(0, RecordStubber.CountSecrets(r));
    }

    [Fact]
    public void CountSecrets_SeesUnstrippedValues()
    {
        Assert.True(RecordStubber.CountSecrets(LoginRecord()) >= 8);
    }
}
