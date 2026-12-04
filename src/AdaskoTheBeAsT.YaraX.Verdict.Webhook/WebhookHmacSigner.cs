using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public static class WebhookHmacSigner
{
    public const string TimestampHeaderName = "X-YaraX-Timestamp";

    public const string SignatureHeaderName = "X-YaraX-Signature-256";

    public static (string Timestamp, string Signature) Sign(
        string secret,
        string payload,
        DateTimeOffset timestampUtc)
    {
        ArgumentException.ThrowIfNullOrEmpty(secret);
        ArgumentNullException.ThrowIfNull(payload);

        var timestamp = timestampUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var signature = ComputeSignature(secret, timestamp, payload);
        return (timestamp, signature);
    }

    public static bool Verify(
        string secret,
        string timestamp,
        string payload,
        string providedSignature)
    {
        if (string.IsNullOrEmpty(secret)
            || string.IsNullOrWhiteSpace(timestamp)
            || payload is null
            || string.IsNullOrWhiteSpace(providedSignature))
        {
            return false;
        }

        var expected = ComputeSignature(secret, timestamp.Trim(), payload);
        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        var providedBytes = Encoding.UTF8.GetBytes(providedSignature.Trim());
        return expectedBytes.Length == providedBytes.Length
               && CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
    }

    private static string ComputeSignature(
        string secret,
        string timestamp,
        string payload)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var dataBytes = Encoding.UTF8.GetBytes($"{timestamp}.{payload}");
        var hash = HMACSHA256.HashData(keyBytes, dataBytes);
        return $"sha256={Convert.ToHexStringLower(hash)}";
    }
}
