using System.Security.Cryptography;
using System.Text;

namespace LanVaultDrop.Crypto;

/// <summary>
/// Parsed header metadata from a binary <c>.lvdrop</c> authenticated envelope.
/// </summary>
public readonly record struct VaultEnvelopeHeader(
    string Magic,
    byte Version,
    byte[] Salt,
    byte[] Nonce,
    byte[] Tag,
    int CiphertextLength);

/// <summary>
/// Authenticated encryption engine using PBKDF2-SHA256 (150,000 iterations) and AES-256-GCM.
/// Produces and parses compact <c>.lvdrop</c> binary envelopes:
/// <c>[Magic:4 "LVD1"][Version:1][Salt:16][Nonce:12][Tag:16][Ciphertext:N]</c>.
/// </summary>
public static class VaultCipher
{
    public const byte CurrentVersion = 0x01;
    public const int MagicSizeBytes = 4;
    public const int VersionSizeBytes = 1;
    public const int SaltSizeBytes = 16;
    public const int NonceSizeBytes = 12;
    public const int TagSizeBytes = 16;
    public const int KeySizeBytes = 32;
    public const int Pbkdf2Iterations = 150_000;

    public const int AssociatedDataSizeBytes = MagicSizeBytes + VersionSizeBytes + SaltSizeBytes; // 21 bytes
    public const int HeaderSizeBytes = AssociatedDataSizeBytes + NonceSizeBytes + TagSizeBytes;   // 49 bytes

    private static ReadOnlySpan<byte> MagicBytes => "LVD1"u8;

    /// <summary>
    /// Encrypts arbitrary binary data into an authenticated <c>.lvdrop</c> envelope.
    /// </summary>
    public static byte[] EncryptBytes(ReadOnlySpan<byte> plaintext, string pin)
    {
        ValidatePin(pin);

        byte[] envelope = new byte[HeaderSizeBytes + plaintext.Length];
        Span<byte> span = envelope;

        // 1. Write Magic + Version
        MagicBytes.CopyTo(span[..MagicSizeBytes]);
        span[MagicSizeBytes] = CurrentVersion;

        // 2. Generate random Salt and Nonce using OS CSPRNG
        Span<byte> salt = span.Slice(MagicSizeBytes + VersionSizeBytes, SaltSizeBytes);
        Span<byte> nonce = span.Slice(AssociatedDataSizeBytes, NonceSizeBytes);
        Span<byte> tag = span.Slice(AssociatedDataSizeBytes + NonceSizeBytes, TagSizeBytes);
        Span<byte> ciphertext = span.Slice(HeaderSizeBytes);

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        ReadOnlySpan<byte> associatedData = span[..AssociatedDataSizeBytes];

        byte[] key = DeriveKey(pin, salt);
        try
        {
            using var aesGcm = new AesGcm(key, TagSizeBytes);
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Decrypts and authenticates a <c>.lvdrop</c> envelope using the provided PIN.
    /// Throws <see cref="AuthenticationTagMismatchException"/> if the PIN is wrong or any
    /// byte in the salt, nonce, tag, or ciphertext has been tampered with.
    /// </summary>
    public static byte[] DecryptBytes(ReadOnlySpan<byte> envelope, string pin)
    {
        ValidatePin(pin);
        ValidateEnvelopeFraming(envelope);

        ReadOnlySpan<byte> associatedData = envelope[..AssociatedDataSizeBytes];
        ReadOnlySpan<byte> salt = envelope.Slice(MagicSizeBytes + VersionSizeBytes, SaltSizeBytes);
        ReadOnlySpan<byte> nonce = envelope.Slice(AssociatedDataSizeBytes, NonceSizeBytes);
        ReadOnlySpan<byte> tag = envelope.Slice(AssociatedDataSizeBytes + NonceSizeBytes, TagSizeBytes);
        ReadOnlySpan<byte> ciphertext = envelope.Slice(HeaderSizeBytes);

        byte[] plaintext = new byte[ciphertext.Length];
        byte[] key = DeriveKey(pin, salt);
        try
        {
            using var aesGcm = new AesGcm(key, TagSizeBytes);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Encrypts a UTF-8 text note into an authenticated <c>.lvdrop</c> envelope.
    /// </summary>
    public static byte[] EncryptText(string text, string pin)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] plaintext = Encoding.UTF8.GetBytes(text);
        try
        {
            return EncryptBytes(plaintext, pin);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Decrypts an authenticated <c>.lvdrop</c> envelope back into a UTF-8 string.
    /// </summary>
    public static string DecryptText(ReadOnlySpan<byte> envelope, string pin)
    {
        byte[] plaintext = DecryptBytes(envelope, pin);
        try
        {
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Encrypts a file from disk and writes an authenticated <c>.lvdrop</c> envelope to <paramref name="outputPath"/>.
    /// </summary>
    public static void EncryptFile(string inputPath, string outputPath, string pin)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        if (!File.Exists(inputPath))
        {
            throw new FileNotFoundException($"Input file not found: '{inputPath}'.", inputPath);
        }

        byte[] plaintext = File.ReadAllBytes(inputPath);
        try
        {
            byte[] envelope = EncryptBytes(plaintext, pin);
            EnsureParentDirectoryExists(outputPath);
            File.WriteAllBytes(outputPath, envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Decrypts a <c>.lvdrop</c> file from disk and writes the authenticated plaintext to <paramref name="outputPath"/>.
    /// The output file is only written after GCM authentication succeeds.
    /// </summary>
    public static void DecryptFile(string inputPath, string outputPath, string pin)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        if (!File.Exists(inputPath))
        {
            throw new FileNotFoundException($"Encrypted envelope not found: '{inputPath}'.", inputPath);
        }

        byte[] envelope = File.ReadAllBytes(inputPath);
        byte[] plaintext = DecryptBytes(envelope, pin);
        try
        {
            EnsureParentDirectoryExists(outputPath);
            File.WriteAllBytes(outputPath, plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Parses and validates the <c>.lvdrop</c> framing header without decrypting the payload.
    /// </summary>
    public static VaultEnvelopeHeader InspectHeader(ReadOnlySpan<byte> envelope)
    {
        ValidateEnvelopeFraming(envelope);

        string magic = Encoding.ASCII.GetString(envelope[..MagicSizeBytes]);
        byte version = envelope[MagicSizeBytes];
        byte[] salt = envelope.Slice(MagicSizeBytes + VersionSizeBytes, SaltSizeBytes).ToArray();
        byte[] nonce = envelope.Slice(AssociatedDataSizeBytes, NonceSizeBytes).ToArray();
        byte[] tag = envelope.Slice(AssociatedDataSizeBytes + NonceSizeBytes, TagSizeBytes).ToArray();
        int ciphertextLength = envelope.Length - HeaderSizeBytes;

        return new VaultEnvelopeHeader(magic, version, salt, nonce, tag, ciphertextLength);
    }

    /// <summary>
    /// Computes the lowercase hexadecimal SHA-256 digest of the given payload.
    /// </summary>
    public static string ComputeSha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(data, hash);
        return Convert.ToHexStringLower(hash);
    }

    private static byte[] DeriveKey(string pin, ReadOnlySpan<byte> salt)
    {
        byte[] pinBytes = Encoding.UTF8.GetBytes(pin);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                pinBytes,
                salt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
        }
    }

    private static void ValidatePin(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin))
        {
            throw new ArgumentException("PIN must not be null, empty, or whitespace.", nameof(pin));
        }
    }

    private static void ValidateEnvelopeFraming(ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length < HeaderSizeBytes)
        {
            throw new InvalidDataException(
                $"Invalid .lvdrop envelope: expected at least {HeaderSizeBytes} bytes, got {envelope.Length}.");
        }

        if (!envelope[..MagicSizeBytes].SequenceEqual(MagicBytes))
        {
            throw new InvalidDataException("Invalid .lvdrop envelope: missing 'LVD1' magic header.");
        }

        byte version = envelope[MagicSizeBytes];
        if (version != CurrentVersion)
        {
            throw new InvalidDataException(
                $"Unsupported .lvdrop envelope version: 0x{version:X2} (supported: 0x{CurrentVersion:X2}).");
        }
    }

    private static void EnsureParentDirectoryExists(string filePath)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
    }
}
