using KeeperPass.Engine.Security;

namespace KeeperPass.Engine.Tests;

public class ProtectedMemoryTests
{
    [Fact]
    public void ProtectThenUnprotect_RestoresContent()
    {
        var original = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var data = (byte[])original.Clone();

        ProtectedMemory.Protect(data);
        Assert.NotEqual(original, data);

        ProtectedMemory.Unprotect(data);
        Assert.Equal(original, data);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(33)]
    public void Protect_RejectsNonBlockSizes(int length)
    {
        Assert.Throws<ArgumentException>(() => ProtectedMemory.Protect(new byte[length]));
    }
}

public class KeySealerTests
{
    [Fact]
    public void SealAll_EncryptsEveryTrackedKey_UnsealAll_RestoresThem()
    {
        var keys = Enumerable.Range(0, 3).Select(_ => System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToArray();
        var copies = keys.Select(k => (byte[])k.Clone()).ToArray();
        var sealer = new KeySealer();
        foreach (var k in keys) sealer.Track(k);
        sealer.Track(keys[0]);

        Assert.Equal(3, sealer.TrackedCount);

        sealer.SealAll();
        Assert.True(sealer.IsSealed);
        for (var i = 0; i < keys.Length; i++) Assert.NotEqual(copies[i], keys[i]);

        sealer.UnsealAll();
        Assert.False(sealer.IsSealed);
        for (var i = 0; i < keys.Length; i++) Assert.Equal(copies[i], keys[i]);
    }

    [Fact]
    public void Track_WhileSealed_Throws()
    {
        var sealer = new KeySealer();
        sealer.Track(new byte[32]);
        sealer.SealAll();
        Assert.Throws<InvalidOperationException>(() => sealer.Track(new byte[32]));
    }

    [Fact]
    public void Track_SkipsKeysThatAreNotBlockSized()
    {
        var sealer = new KeySealer();
        sealer.Track(new byte[20]);
        sealer.Track(null);
        Assert.Equal(0, sealer.TrackedCount);
        Assert.Equal(1, sealer.SkippedCount);
    }

    [Fact]
    public void DestroyAll_ZeroesKeys()
    {
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var sealer = new KeySealer();
        sealer.Track(key);
        sealer.SealAll();
        sealer.DestroyAll();
        Assert.All(key, b => Assert.Equal(0, b));
    }
}

public class SealedBufferTests
{
    [Fact]
    public void Use_ExposesOriginalBytes_AndZeroesSource()
    {
        var source = "correct horse battery"u8.ToArray();
        var expected = (byte[])source.Clone();

        using var sealedBuffer = SealedBuffer.TakeOwnership(source);

        Assert.All(source, b => Assert.Equal(0, b));
        Assert.Equal(expected, sealedBuffer.Use(span => span.ToArray()));
    }
}
