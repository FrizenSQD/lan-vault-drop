using System.Security.Cryptography;
using LanVaultDrop.Core;
using LanVaultDrop.Crypto;

namespace LanVaultDrop.Tests;

internal static class DropStoreTests
{
    public static void Register(TestRunner runner)
    {
        const string suite = nameof(DropStoreTests);

        runner.Add(suite, nameof(CreateAndUnlockFileDrop_BurnAfterReadDefault_BurnsAfterFirstUnlock), CreateAndUnlockFileDrop_BurnAfterReadDefault_BurnsAfterFirstUnlock);
        runner.Add(suite, nameof(CreateAndUnlockNoteDrop_MultiDownloadQuota_EnforcesExactLimit), CreateAndUnlockNoteDrop_MultiDownloadQuota_EnforcesExactLimit);
        runner.Add(suite, nameof(DropTtl_Expiration_DestroysPayloadAndRejectsUnlock), DropTtl_Expiration_DestroysPayloadAndRejectsUnlock);
        runner.Add(suite, nameof(BruteForcePin_Lockout_BlocksAfterMaxAttemptsAndRecoversAfterWindow), BruteForcePin_Lockout_BlocksAfterMaxAttemptsAndRecoversAfterWindow);
        runner.Add(suite, nameof(PerClientRateLimit_Isolation_DoesNotBlockOtherClients), PerClientRateLimit_Isolation_DoesNotBlockOtherClients);
        runner.Add(suite, nameof(SanitizeFileName_NeutralizesPathTraversalAndControlChars), SanitizeFileName_NeutralizesPathTraversalAndControlChars);
    }

    private static void CreateAndUnlockFileDrop_BurnAfterReadDefault_BurnsAfterFirstUnlock()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new DropStore(timeProvider: clock);
        byte[] content = RandomNumberGenerator.GetBytes(4096);

        DropMetadata created = store.CreateFileDrop("report.pdf", content, "135790", TimeSpan.FromMinutes(10));
        Assert.Equal(DropKind.File, created.Kind);
        Assert.Equal("report.pdf", created.FileName);
        Assert.Equal("application/pdf", created.ContentType);
        Assert.Equal(DropStatus.Active, created.Status);
        Assert.True(created.BurnAfterRead);
        Assert.Equal(1, created.RemainingDownloads);
        Assert.Equal(VaultCipher.ComputeSha256Hex(content), created.Sha256Hex);

        DropUnlockResult first = store.UnlockAndConsume(created.Id, "135790", "192.168.1.15");
        Assert.Equal(DropAccessStatus.Success, first.Status);
        Assert.BytesEqual(content, first.PlaintextBytes!);
        Assert.Equal(DropStatus.Burned, first.Metadata!.Status);
        Assert.Equal(0, first.Metadata.RemainingDownloads);

        DropUnlockResult second = store.UnlockAndConsume(created.Id, "135790", "192.168.1.15");
        Assert.Equal(DropAccessStatus.Burned, second.Status);
    }

    private static void CreateAndUnlockNoteDrop_MultiDownloadQuota_EnforcesExactLimit()
    {
        var store = new DropStore();
        DropMetadata meta = store.CreateNoteDrop("SSH token: xyz-987", "246810", TimeSpan.FromMinutes(15), maxDownloads: 2);

        DropUnlockResult first = store.UnlockAndConsume(meta.Id, "246810", "192.168.1.20");
        Assert.Equal(DropAccessStatus.Success, first.Status);
        Assert.Equal("SSH token: xyz-987", first.PlaintextNote);
        Assert.Equal(DropStatus.Active, first.Metadata!.Status);
        Assert.Equal(1, first.Metadata.RemainingDownloads);

        DropUnlockResult second = store.UnlockAndConsume(meta.Id, "246810", "192.168.1.21");
        Assert.Equal(DropAccessStatus.Success, second.Status);
        Assert.Equal("SSH token: xyz-987", second.PlaintextNote);
        Assert.Equal(DropStatus.Burned, second.Metadata!.Status);
        Assert.Equal(0, second.Metadata.RemainingDownloads);

        DropUnlockResult third = store.UnlockAndConsume(meta.Id, "246810", "192.168.1.22");
        Assert.Equal(DropAccessStatus.Burned, third.Status);
    }

    private static void DropTtl_Expiration_DestroysPayloadAndRejectsUnlock()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new DropStore(timeProvider: clock);

        DropMetadata meta = store.CreateNoteDrop("ephemeral-secret", "555111", TimeSpan.FromMinutes(5));
        Assert.Equal(DropStatus.Active, store.GetMetadata(meta.Id)!.Status);

        clock.Advance(TimeSpan.FromMinutes(5).Add(TimeSpan.FromSeconds(1)));

        Assert.Equal(DropStatus.Expired, store.GetMetadata(meta.Id)!.Status);
        DropUnlockResult attempt = store.UnlockAndConsume(meta.Id, "555111", "10.0.0.2");
        Assert.Equal(DropAccessStatus.Expired, attempt.Status);
    }

    private static void BruteForcePin_Lockout_BlocksAfterMaxAttemptsAndRecoversAfterWindow()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero));
        var options = new DropStoreOptions(MaxPinAttempts: 3, LockoutDuration: TimeSpan.FromSeconds(45));
        var store = new DropStore(options, clock);

        DropMetadata meta = store.CreateNoteDrop("vault-secret", "999888", TimeSpan.FromMinutes(30));

        DropUnlockResult bad1 = store.UnlockAndConsume(meta.Id, "000001", "192.168.1.99");
        Assert.Equal(DropAccessStatus.InvalidPin, bad1.Status);
        Assert.Equal(2, bad1.RemainingPinAttempts);

        DropUnlockResult bad2 = store.UnlockAndConsume(meta.Id, "000002", "192.168.1.99");
        Assert.Equal(DropAccessStatus.InvalidPin, bad2.Status);
        Assert.Equal(1, bad2.RemainingPinAttempts);

        DropUnlockResult bad3 = store.UnlockAndConsume(meta.Id, "000003", "192.168.1.99");
        Assert.Equal(DropAccessStatus.RateLimited, bad3.Status);
        Assert.Equal(0, bad3.RemainingPinAttempts);
        Assert.True(bad3.RetryAfter >= TimeSpan.FromSeconds(44));

        // Even with the RIGHT PIN, attacker remains locked out during the lockout window
        DropUnlockResult lockedAttempt = store.UnlockAndConsume(meta.Id, "999888", "192.168.1.99");
        Assert.Equal(DropAccessStatus.RateLimited, lockedAttempt.Status);

        // Advance past lockout duration -> client can now unlock with valid PIN
        clock.Advance(TimeSpan.FromSeconds(46));
        DropUnlockResult recovered = store.UnlockAndConsume(meta.Id, "999888", "192.168.1.99");
        Assert.Equal(DropAccessStatus.Success, recovered.Status);
        Assert.Equal("vault-secret", recovered.PlaintextNote);
    }

    private static void PerClientRateLimit_Isolation_DoesNotBlockOtherClients()
    {
        var options = new DropStoreOptions(MaxPinAttempts: 2, LockoutDuration: TimeSpan.FromSeconds(60));
        var store = new DropStore(options);
        DropMetadata meta = store.CreateNoteDrop("shared-secret", "777666", TimeSpan.FromMinutes(10));

        Assert.Equal(DropAccessStatus.InvalidPin, store.UnlockAndConsume(meta.Id, "111111", "192.168.1.99").Status);
        Assert.Equal(DropAccessStatus.RateLimited, store.UnlockAndConsume(meta.Id, "222222", "192.168.1.99").Status);

        // Legitimate phone on another IP is unaffected
        DropUnlockResult ok = store.UnlockAndConsume(meta.Id, "777666", "192.168.1.42");
        Assert.Equal(DropAccessStatus.Success, ok.Status);
        Assert.Equal("shared-secret", ok.PlaintextNote);
    }

    private static void SanitizeFileName_NeutralizesPathTraversalAndControlChars()
    {
        Assert.Equal("passwd", DropStore.SanitizeFileName("../../../../etc/passwd"));
        Assert.Equal("cmd.exe", DropStore.SanitizeFileName(@"C:\Windows\System32\cmd.exe"));
        Assert.Equal("drop.bin", DropStore.SanitizeFileName("..."));
        string cleaned = DropStore.SanitizeFileName("my\0bad\nfile.txt");
        Assert.False(cleaned.Contains('\0') || cleaned.Contains('\n'));
    }
}
