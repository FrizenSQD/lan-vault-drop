namespace LanVaultDrop.Core;

public enum DropKind
{
    File,
    Note,
}

public enum DropStatus
{
    Active,
    Burned,
    Expired,
}

public enum DropAccessStatus
{
    Success,
    NotFound,
    Expired,
    Burned,
    InvalidPin,
    RateLimited,
    IntegrityError,
}

public sealed record DropMetadata(
    string Id,
    DropKind Kind,
    string FileName,
    string ContentType,
    long OriginalSizeBytes,
    string Sha256Hex,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    int MaxDownloads,
    int DownloadCount,
    DropStatus Status)
{
    public bool BurnAfterRead => MaxDownloads == 1;

    public int? RemainingDownloads => MaxDownloads <= 0
        ? null
        : Math.Max(0, MaxDownloads - DownloadCount);
}

public sealed record DropUnlockResult(
    DropAccessStatus Status,
    byte[]? PlaintextBytes = null,
    string? PlaintextNote = null,
    DropMetadata? Metadata = null,
    int RemainingPinAttempts = 0,
    TimeSpan? RetryAfter = null,
    string? ErrorMessage = null);

public sealed record DropStoreOptions(
    int MaxPinAttempts = 5,
    TimeSpan? LockoutDuration = null)
{
    public TimeSpan EffectiveLockoutDuration => LockoutDuration ?? TimeSpan.FromSeconds(60);
}

public sealed record ReceivedUploadRecord(
    string SavedFileName,
    string FullPath,
    long SizeBytes,
    string Sha256Hex,
    bool IsNote,
    bool EncryptedAtRest,
    DateTimeOffset ReceivedAtUtc);
