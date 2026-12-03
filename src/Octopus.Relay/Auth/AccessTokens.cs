using System.Buffers;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Octopus.Relay.Auth;

/// <param name="Issued">When the token was issued, in Unix milliseconds.</param>
public readonly record struct AccessGrant(string AccountId, string DeviceId, long Issued = 0);

/// <summary>
/// HMAC-signed access tokens (<c>oa1.&lt;payload&gt;.&lt;HMAC&gt;</c>), valid for three days. <see cref="Validate"/>
/// also asks the store whether the device is still signed in: the revocation table is in memory only, and a token
/// lives longer than a restart is sure to take.
/// </summary>
public sealed class AccessTokens(byte[] serverSecret, TimeProvider time)
{
    /// <summary>
    /// Clients up to v1.0.1142 clamp <c>expiresIn</c> to a day and simply refresh sooner; tokens issued under the
    /// earlier 15 minutes run out as they always did.
    /// </summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(3);

    private const string Prefix = "oa1.";
    private const int MaxLength = 1024;

    private readonly ConcurrentDictionary<string, long> _revoked = new(StringComparer.Ordinal);
    private readonly byte[] _key = Secrets.DeriveKey(serverSecret, "access-token");

    public string Issue(string accountId, string deviceId)
    {
        var now = time.GetUtcNow();
        var issued = now.ToUnixTimeMilliseconds();
        if (_revoked.TryGetValue(deviceId, out var revokedAt) && issued <= revokedAt)
        {
            issued = revokedAt + 1;
        }

        using var buffer = new MemoryStream(128);
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("a", accountId);
            json.WriteString("d", deviceId);
            json.WriteNumber("i", issued);
            json.WriteNumber("e", (now + Lifetime).ToUnixTimeSeconds());
            json.WriteEndObject();
        }

        var jsonSpan = buffer.TryGetBuffer(out var seg)
            ? seg.AsSpan(0, (int)buffer.Length)
            : buffer.ToArray().AsSpan();
        var payload = Base64Url.EncodeToString(jsonSpan);
        Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes];
        SignPayload(payload, mac);
        return $"{Prefix}{payload}.{Base64Url.EncodeToString(mac)}";
    }

    public bool TryValidate(string? token, out AccessGrant grant)
    {
        grant = default;
        if (token is null || token.Length > MaxLength || !token.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var span = token.AsSpan();
        var dot = span[Prefix.Length..].IndexOf('.');
        if (dot < 0)
        {
            return false;
        }

        dot += Prefix.Length;
        var macChars = span[(dot + 1)..];
        if (macChars.Contains('.'))
        {
            return false;
        }

        var signedChars = span[..dot];
        Span<byte> signedBytes = stackalloc byte[MaxLength];
        if (Ascii.FromUtf16(signedChars, signedBytes, out var signedByteCount) != OperationStatus.Done)
        {
            return false;
        }

        Span<byte> expectedMac = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.TryHashData(_key, signedBytes[..signedByteCount], expectedMac, out _);

        Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes + 4];
        if (!Base64Url.TryDecodeFromChars(macChars, mac, out var macLength)
            || !Secrets.FixedTimeEquals(mac[..macLength], expectedMac))
        {
            return false;
        }

        Span<byte> payloadBytes = stackalloc byte[MaxLength];
        if (!Base64Url.TryDecodeFromChars(span[Prefix.Length..dot], payloadBytes, out var payloadByteCount))
        {
            return false;
        }

        try
        {
            var reader = new Utf8JsonReader(payloadBytes[..payloadByteCount]);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            string? accountId = null;
            string? deviceId = null;
            long? issued = null;
            long? expires = null;

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return false;
                }

                if (reader.ValueTextEquals("a"u8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                    {
                        return false;
                    }

                    accountId = reader.GetString();
                }
                else if (reader.ValueTextEquals("d"u8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.String)
                    {
                        return false;
                    }

                    deviceId = reader.GetString();
                }
                else if (reader.ValueTextEquals("i"u8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetInt64(out var i))
                    {
                        return false;
                    }

                    issued = i;
                }
                else if (reader.ValueTextEquals("e"u8))
                {
                    if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetInt64(out var e))
                    {
                        return false;
                    }

                    expires = e;
                }
                else
                {
                    if (!reader.Read())
                    {
                        return false;
                    }

                    reader.Skip();
                }
            }

            if (accountId is null || deviceId is null || issued is null || expires is null
                || expires.Value <= time.GetUtcNow().ToUnixTimeSeconds())
            {
                return false;
            }

            if (_revoked.TryGetValue(deviceId, out var revokedAt) && issued.Value <= revokedAt)
            {
                return false;
            }

            grant = new AccessGrant(accountId, deviceId, issued.Value);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// <see cref="TryValidate"/>, and the device the token was issued to is still signed in as it was then: removed,
    /// signed out everywhere, given away by a replayed refresh token, or signed in anew since, it does not count.
    /// </summary>
    public AccessGrant? Validate(string? token, Storage.JsonStateStore store)
    {
        if (!TryValidate(token, out var grant))
        {
            return null;
        }

        var device = store.GetDevice(grant.DeviceId);
        return device is not null && grant.Issued >= device.CreatedAt.ToUnixTimeMilliseconds() ? grant : null;
    }

    public void Revoke(string deviceId)
    {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        _revoked.AddOrUpdate(deviceId, now, (_, earlier) => Math.Max(earlier + 1, now));

        var stale = now - (long)Lifetime.TotalMilliseconds - 1000;
        foreach (var entry in _revoked)
        {
            if (entry.Value < stale)
            {
                _revoked.TryRemove(entry);
            }
        }
    }

    private void SignPayload(string payload, Span<byte> destination)
    {
        var length = Prefix.Length + payload.Length;
        byte[]? rented = null;
        Span<byte> input = length <= 512
            ? stackalloc byte[512]
            : (rented = ArrayPool<byte>.Shared.Rent(length));
        try
        {
            "oa1."u8.CopyTo(input);
            Encoding.ASCII.GetBytes(payload, input[Prefix.Length..]);
            HMACSHA256.TryHashData(_key, input[..length], destination, out _);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }
}
