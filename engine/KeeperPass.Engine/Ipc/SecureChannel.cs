using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using KeeperPass.Engine.Security;

namespace KeeperPass.Engine.Ipc;

/// <summary>
/// Encrypts secret payloads between core and engine.
///
/// Handshake: ECDH P-256 (both sides ephemeral), HKDF-SHA256 over the raw shared secret,
/// salt = engine_pub || core_pub, info = "keeperpass-ipc-v1" → 32-byte AES-256-GCM key.
/// Envelope: { "n": base64(12-byte nonce), "c": base64(ciphertext || 16-byte tag) },
/// AAD = "kp1|" + purpose (e.g. "kp1|req|auth.submit", "kp1|res|record.get_secret").
///
/// The pipe is private to the parent, so the peer is not authenticated; the point is that
/// plaintext secrets never sit in pipe buffers.
/// </summary>
internal sealed class SecureChannel : IDisposable
{
    private static readonly byte[] Info = "keeperpass-ipc-v1"u8.ToArray();
    private readonly ECDiffieHellman _ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    private SealedBuffer? _key;

    public byte[] PublicKey { get; }

    public bool IsEstablished => _key is not null;

    public SecureChannel()
    {
        var q = _ecdh.ExportParameters(false).Q;
        PublicKey = [0x04, .. q.X!, .. q.Y!];
    }

    public void Establish(byte[] corePublicKey)
    {
        if (_key is not null) throw new InvalidOperationException("Channel already established.");
        if (corePublicKey.Length != 65 || corePublicKey[0] != 0x04)
            throw new ArgumentException("Expected an uncompressed SEC1 P-256 point.");

        using var peer = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = corePublicKey[1..33], Y = corePublicKey[33..65] },
        });

        var shared = _ecdh.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            byte[] salt = [.. PublicKey, .. corePublicKey];
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, Info);
            _key = SealedBuffer.TakeOwnership(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    public JsonObject Encrypt(ReadOnlySpan<byte> plaintext, string purpose)
    {
        var key = _key ?? throw new InvalidOperationException("Channel not established.");
        var nonce = RandomNumberGenerator.GetBytes(12);
        var output = new byte[plaintext.Length + 16];
        var aad = Aad(purpose);
        var plain = plaintext.ToArray();
        try
        {
            key.Use(k =>
            {
                using var gcm = new AesGcm(k, 16);
                gcm.Encrypt(nonce, plain, output.AsSpan(0, plain.Length), output.AsSpan(plain.Length), aad);
                return 0;
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        return new JsonObject
        {
            ["n"] = Convert.ToBase64String(nonce),
            ["c"] = Convert.ToBase64String(output),
        };
    }

    /// <summary>Returns the plaintext. The caller owns it and must zero it.</summary>
    public byte[] Decrypt(JsonNode? envelope, string purpose)
    {
        var key = _key ?? throw new InvalidOperationException("Channel not established.");
        if (envelope is not JsonObject obj) throw new RpcException(RpcErrors.InvalidParams, "Expected an encrypted envelope.");
        var nonce = Convert.FromBase64String((string?)obj["n"] ?? throw new RpcException(RpcErrors.InvalidParams, "Missing nonce."));
        var data = Convert.FromBase64String((string?)obj["c"] ?? throw new RpcException(RpcErrors.InvalidParams, "Missing ciphertext."));
        if (nonce.Length != 12 || data.Length < 16) throw new RpcException(RpcErrors.InvalidParams, "Malformed envelope.");

        var plain = new byte[data.Length - 16];
        var aad = Aad(purpose);
        try
        {
            key.Use(k =>
            {
                using var gcm = new AesGcm(k, 16);
                gcm.Decrypt(nonce, data.AsSpan(0, plain.Length), data.AsSpan(plain.Length), plain, aad);
                return 0;
            });
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new RpcException(RpcErrors.InvalidParams, "Envelope failed authentication.");
        }

        return plain;
    }

    private static byte[] Aad(string purpose) => Encoding.UTF8.GetBytes("kp1|" + purpose);

    public void Dispose()
    {
        _key?.Dispose();
        _ecdh.Dispose();
    }
}
