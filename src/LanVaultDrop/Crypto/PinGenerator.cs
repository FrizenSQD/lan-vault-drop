using System.Security.Cryptography;
using System.Text;

namespace LanVaultDrop.Crypto;

/// <summary>
/// Cryptographically secure PIN, drop identifier, and constant-time comparison helpers.
/// </summary>
public static class PinGenerator
{
    private const string DropIdAlphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    /// <summary>
    /// Generates a cryptographically random numeric PIN of the specified length (default: 6 digits).
    /// </summary>
    public static string GenerateNumericPin(int digits = 6)
    {
        if (digits < 4 || digits > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(digits), "PIN length must be between 4 and 16 digits.");
        }

        Span<char> chars = stackalloc char[digits];
        for (int i = 0; i < digits; i++)
        {
            chars[i] = (char)('0' + RandomNumberGenerator.GetInt32(0, 10));
        }

        return new string(chars);
    }

    /// <summary>
    /// Generates a URL-safe, unambiguous random drop identifier.
    /// </summary>
    public static string GenerateDropId(int length = 12)
    {
        if (length < 6 || length > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Drop ID length must be between 6 and 32.");
        }

        Span<char> chars = stackalloc char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = DropIdAlphabet[RandomNumberGenerator.GetInt32(0, DropIdAlphabet.Length)];
        }

        return new string(chars);
    }

    /// <summary>
    /// Compares two secrets in constant time using SHA-256 digests so string lengths are not leaked.
    /// </summary>
    public static bool FixedTimeVerifySecret(string expected, string provided)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(provided);

        Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> providedHash = stackalloc byte[SHA256.HashSizeInBytes];

        byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
        byte[] providedBytes = Encoding.UTF8.GetBytes(provided);
        try
        {
            SHA256.HashData(expectedBytes, expectedHash);
            SHA256.HashData(providedBytes, providedHash);
            return CryptographicOperations.FixedTimeEquals(expectedHash, providedHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expectedBytes);
            CryptographicOperations.ZeroMemory(providedBytes);
        }
    }
}
