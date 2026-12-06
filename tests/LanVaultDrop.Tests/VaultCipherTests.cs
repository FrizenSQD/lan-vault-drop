using System.Security.Cryptography;
using LanVaultDrop.Crypto;

namespace LanVaultDrop.Tests;

internal static class VaultCipherTests
{
    public static void Register(TestRunner runner)
    {
        const string suite = nameof(VaultCipherTests);

        runner.Add(suite, nameof(EncryptDecryptBytes_Roundtrip_BinaryAndRandomPayload), EncryptDecryptBytes_Roundtrip_BinaryAndRandomPayload);
        runner.Add(suite, nameof(EncryptDecryptBytes_EmptyPayload_Roundtrip), EncryptDecryptBytes_EmptyPayload_Roundtrip);
        runner.Add(suite, nameof(EncryptDecryptText_UnicodeEmojiMultiline_Roundtrip), EncryptDecryptText_UnicodeEmojiMultiline_Roundtrip);
        runner.Add(suite, nameof(Encrypt_SameInputAndPin_UsesFreshSaltAndNonce), Encrypt_SameInputAndPin_UsesFreshSaltAndNonce);
        runner.Add(suite, nameof(Decrypt_WrongPin_ThrowsAuthenticationTagMismatch), Decrypt_WrongPin_ThrowsAuthenticationTagMismatch);
        runner.Add(suite, nameof(Decrypt_TamperedCiphertext_ThrowsAuthenticationTagMismatch), Decrypt_TamperedCiphertext_ThrowsAuthenticationTagMismatch);
        runner.Add(suite, nameof(Decrypt_TamperedTag_ThrowsAuthenticationTagMismatch), Decrypt_TamperedTag_ThrowsAuthenticationTagMismatch);
        runner.Add(suite, nameof(Decrypt_TamperedNonceAndSalt_ThrowsAuthenticationTagMismatch), Decrypt_TamperedNonceAndSalt_ThrowsAuthenticationTagMismatch);
        runner.Add(suite, nameof(Decrypt_InvalidMagicOrTruncatedEnvelope_ThrowsInvalidData), Decrypt_InvalidMagicOrTruncatedEnvelope_ThrowsInvalidData);
        runner.Add(suite, nameof(EncryptDecryptFile_RoundtripAndFailedDecryptLeavesNoOutput), EncryptDecryptFile_RoundtripAndFailedDecryptLeavesNoOutput);
    }

    private static void EncryptDecryptBytes_Roundtrip_BinaryAndRandomPayload()
    {
        byte[] payload = RandomNumberGenerator.GetBytes(64 * 1024 + 137);
        byte[] envelope = VaultCipher.EncryptBytes(payload, "482910");

        Assert.Equal(VaultCipher.HeaderSizeBytes + payload.Length, envelope.Length);

        VaultEnvelopeHeader header = VaultCipher.InspectHeader(envelope);
        Assert.Equal("LVD1", header.Magic);
        Assert.Equal(VaultCipher.CurrentVersion, header.Version);
        Assert.Equal(VaultCipher.SaltSizeBytes, header.Salt.Length);
        Assert.Equal(VaultCipher.NonceSizeBytes, header.Nonce.Length);
        Assert.Equal(VaultCipher.TagSizeBytes, header.Tag.Length);
        Assert.Equal(payload.Length, header.CiphertextLength);

        byte[] decrypted = VaultCipher.DecryptBytes(envelope, "482910");
        Assert.BytesEqual(payload, decrypted);
    }

    private static void EncryptDecryptBytes_EmptyPayload_Roundtrip()
    {
        byte[] envelope = VaultCipher.EncryptBytes([], "000000");
        Assert.Equal(VaultCipher.HeaderSizeBytes, envelope.Length);

        byte[] decrypted = VaultCipher.DecryptBytes(envelope, "000000");
        Assert.Equal(0, decrypted.Length);
    }

    private static void EncryptDecryptText_UnicodeEmojiMultiline_Roundtrip()
    {
        const string note = "Wi-Fi Password: S3cr3t!🔐\nLine 2: Привет мир — 日本語 — café";
        byte[] envelope = VaultCipher.EncryptText(note, "918273");
        string decrypted = VaultCipher.DecryptText(envelope, "918273");
        Assert.Equal(note, decrypted);
    }

    private static void Encrypt_SameInputAndPin_UsesFreshSaltAndNonce()
    {
        byte[] first = VaultCipher.EncryptText("identical-secret", "123456");
        byte[] second = VaultCipher.EncryptText("identical-secret", "123456");

        VaultEnvelopeHeader h1 = VaultCipher.InspectHeader(first);
        VaultEnvelopeHeader h2 = VaultCipher.InspectHeader(second);

        Assert.False(h1.Salt.SequenceEqual(h2.Salt), "Salts must be freshly randomized per encryption.");
        Assert.False(h1.Nonce.SequenceEqual(h2.Nonce), "Nonces must be freshly randomized per encryption.");
        Assert.False(first.SequenceEqual(second), "Ciphertexts must differ for identical inputs.");
    }

    private static void Decrypt_WrongPin_ThrowsAuthenticationTagMismatch()
    {
        byte[] envelope = VaultCipher.EncryptText("top-secret-payload", "654321");
        Assert.Throws<AuthenticationTagMismatchException>(() => VaultCipher.DecryptText(envelope, "654320"));
    }

    private static void Decrypt_TamperedCiphertext_ThrowsAuthenticationTagMismatch()
    {
        byte[] envelope = VaultCipher.EncryptText("integrity-critical-data", "112233");
        envelope[^1] ^= 0x01; // Flip 1 bit in ciphertext

        Assert.Throws<AuthenticationTagMismatchException>(() => VaultCipher.DecryptBytes(envelope, "112233"));
    }

    private static void Decrypt_TamperedTag_ThrowsAuthenticationTagMismatch()
    {
        byte[] envelope = VaultCipher.EncryptText("tag-check-payload", "334455");
        int tagStart = VaultCipher.AssociatedDataSizeBytes + VaultCipher.NonceSizeBytes;
        envelope[tagStart + 3] ^= 0x80; // Flip 1 bit in GCM tag

        Assert.Throws<AuthenticationTagMismatchException>(() => VaultCipher.DecryptBytes(envelope, "334455"));
    }

    private static void Decrypt_TamperedNonceAndSalt_ThrowsAuthenticationTagMismatch()
    {
        byte[] original = VaultCipher.EncryptText("nonce-and-salt-binding", "556677");

        byte[] badNonce = (byte[])original.Clone();
        badNonce[VaultCipher.AssociatedDataSizeBytes] ^= 0x04;
        Assert.Throws<AuthenticationTagMismatchException>(() => VaultCipher.DecryptBytes(badNonce, "556677"));

        byte[] badSalt = (byte[])original.Clone();
        badSalt[VaultCipher.MagicSizeBytes + VaultCipher.VersionSizeBytes] ^= 0x10;
        Assert.Throws<AuthenticationTagMismatchException>(() => VaultCipher.DecryptBytes(badSalt, "556677"));
    }

    private static void Decrypt_InvalidMagicOrTruncatedEnvelope_ThrowsInvalidData()
    {
        Assert.Throws<InvalidDataException>(() => VaultCipher.DecryptBytes(new byte[10], "123456"));

        byte[] envelope = VaultCipher.EncryptText("magic-test", "123456");
        byte[] badMagic = (byte[])envelope.Clone();
        badMagic[0] = (byte)'X';
        Assert.Throws<InvalidDataException>(() => VaultCipher.DecryptBytes(badMagic, "123456"));

        byte[] badVersion = (byte[])envelope.Clone();
        badVersion[VaultCipher.MagicSizeBytes] = 0x99;
        Assert.Throws<InvalidDataException>(() => VaultCipher.DecryptBytes(badVersion, "123456"));
    }

    private static void EncryptDecryptFile_RoundtripAndFailedDecryptLeavesNoOutput()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lvd-cipher-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string srcPath = Path.Combine(tempDir, "sample.bin");
            string encPath = Path.Combine(tempDir, "sample.lvdrop");
            string okOutPath = Path.Combine(tempDir, "restored.bin");
            string badOutPath = Path.Combine(tempDir, "should-not-exist.bin");

            byte[] original = RandomNumberGenerator.GetBytes(8192);
            File.WriteAllBytes(srcPath, original);

            VaultCipher.EncryptFile(srcPath, encPath, "778899");
            VaultCipher.DecryptFile(encPath, okOutPath, "778899");

            Assert.BytesEqual(original, File.ReadAllBytes(okOutPath));

            Assert.Throws<AuthenticationTagMismatchException>(
                () => VaultCipher.DecryptFile(encPath, badOutPath, "000000"));
            Assert.False(File.Exists(badOutPath), "Failed decryption must not write corrupt output to disk.");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
