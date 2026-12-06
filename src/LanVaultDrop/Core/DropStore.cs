using System.Security.Cryptography;
using System.Text;
using LanVaultDrop.Crypto;

namespace LanVaultDrop.Core;

/// <summary>
/// Thread-safe in-memory encrypted drop vault.
/// Payloads are stored exclusively as AES-256-GCM <c>.lvdrop</c> envelopes (never in plaintext),
/// enforcing TTL expiration, burn-after-read download quotas, per-client PIN brute-force rate limiting,
/// and post-decryption SHA-256 integrity checks.
/// </summary>
public sealed class DropStore
{
    private sealed class DropEntry
    {
        public required string Id { get; init; }
        public required DropKind Kind { get; init; }
        public required string FileName { get; init; }
        public required string ContentType { get; init; }
        public required long OriginalSizeBytes { get; init; }
        public required string OriginalSha256Hex { get; init; }
        public required DateTimeOffset CreatedAtUtc { get; init; }
        public required DateTimeOffset ExpiresAtUtc { get; init; }
        public required int MaxDownloads { get; init; }

        public byte[] EncryptedEnvelope { get; set; } = [];
        public int DownloadCount { get; set; }
        public bool IsBurned { get; set; }
        public bool IsExpired { get; set; }

        public void ScrubEnvelope()
        {
            if (EncryptedEnvelope.Length > 0)
            {
                CryptographicOperations.ZeroMemory(EncryptedEnvelope);
                EncryptedEnvelope = [];
            }
        }
    }

    private sealed class AttemptTracker
    {
        public int FailedAttempts { get; set; }
        public DateTimeOffset? LockedUntilUtc { get; set; }
    }

    private readonly Lock _sync = new();
    private readonly Dictionary<string, DropEntry> _drops = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AttemptTracker> _rateLimits = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly int _maxPinAttempts;
    private readonly TimeSpan _lockoutDuration;

    public DropStore(DropStoreOptions? options = null, TimeProvider? timeProvider = null)
    {
        options ??= new DropStoreOptions();
        if (options.MaxPinAttempts < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPinAttempts must be at least 1.");
        }

        if (options.EffectiveLockoutDuration <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "LockoutDuration must be positive.");
        }

        _maxPinAttempts = options.MaxPinAttempts;
        _lockoutDuration = options.EffectiveLockoutDuration;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Encrypts a binary file payload with the specified PIN and stores it in the vault.
    /// </summary>
    public DropMetadata CreateFileDrop(
        string fileName,
        ReadOnlySpan<byte> plaintext,
        string pin,
        TimeSpan ttl,
        int maxDownloads = 1,
        string? contentType = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ValidateDropParameters(ttl, maxDownloads);

        string safeName = SanitizeFileName(fileName);
        string resolvedContentType = string.IsNullOrWhiteSpace(contentType)
            ? GuessContentType(safeName)
            : contentType;

        string sha256 = VaultCipher.ComputeSha256Hex(plaintext);
        byte[] envelope = VaultCipher.EncryptBytes(plaintext, pin);

        return RegisterEntry(
            DropKind.File,
            safeName,
            resolvedContentType,
            plaintext.Length,
            sha256,
            envelope,
            ttl,
            maxDownloads);
    }

    /// <summary>
    /// Encrypts a UTF-8 clipboard note with the specified PIN and stores it in the vault.
    /// </summary>
    public DropMetadata CreateNoteDrop(
        string noteText,
        string pin,
        TimeSpan ttl,
        int maxDownloads = 1)
    {
        ArgumentNullException.ThrowIfNull(noteText);
        ValidateDropParameters(ttl, maxDownloads);

        byte[] plaintext = Encoding.UTF8.GetBytes(noteText);
        try
        {
            string sha256 = VaultCipher.ComputeSha256Hex(plaintext);
            byte[] envelope = VaultCipher.EncryptBytes(plaintext, pin);

            return RegisterEntry(
                DropKind.Note,
                "secret-note.txt",
                "text/plain; charset=utf-8",
                plaintext.Length,
                sha256,
                envelope,
                ttl,
                maxDownloads);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Returns public metadata for a drop without exposing or decrypting its payload.
    /// </summary>
    public DropMetadata? GetMetadata(string dropId)
    {
        if (string.IsNullOrWhiteSpace(dropId))
        {
            return null;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_sync)
        {
            if (!_drops.TryGetValue(dropId, out DropEntry? entry))
            {
                return null;
            }

            RefreshExpirationLocked(entry, now);
            return ToMetadata(entry);
        }
    }

    /// <summary>
    /// Attempts to decrypt and consume a drop with the supplied PIN, enforcing rate limits,
    /// TTL expiration, SHA-256 verification, and burn-after-read semantics.
    /// </summary>
    public DropUnlockResult UnlockAndConsume(string dropId, string pin, string clientKey)
    {
        if (string.IsNullOrWhiteSpace(dropId))
        {
            return new DropUnlockResult(DropAccessStatus.NotFound, ErrorMessage: "Drop not found.");
        }

        string normalizedClient = string.IsNullOrWhiteSpace(clientKey) ? "anonymous" : clientKey.Trim();
        string rateKey = $"drop:{dropId}:{normalizedClient}";
        DateTimeOffset now = _timeProvider.GetUtcNow();

        byte[] envelopeSnapshot;
        DropKind kind;

        lock (_sync)
        {
            if (TryGetLockoutRemainingLocked(rateKey, now, out TimeSpan retryAfter))
            {
                return new DropUnlockResult(
                    DropAccessStatus.RateLimited,
                    RemainingPinAttempts: 0,
                    RetryAfter: retryAfter,
                    ErrorMessage: $"Too many failed PIN attempts. Try again in {Math.Ceiling(retryAfter.TotalSeconds)}s.");
            }

            if (!_drops.TryGetValue(dropId, out DropEntry? entry))
            {
                return new DropUnlockResult(DropAccessStatus.NotFound, ErrorMessage: "Drop not found.");
            }

            RefreshExpirationLocked(entry, now);

            if (entry.IsExpired)
            {
                return new DropUnlockResult(
                    DropAccessStatus.Expired,
                    Metadata: ToMetadata(entry),
                    ErrorMessage: "This drop has expired and its encrypted payload was destroyed.");
            }

            if (entry.IsBurned)
            {
                return new DropUnlockResult(
                    DropAccessStatus.Burned,
                    Metadata: ToMetadata(entry),
                    ErrorMessage: "This drop has already reached its maximum download limit and was burned.");
            }

            if (string.IsNullOrWhiteSpace(pin))
            {
                return RecordFailedAttemptLocked(rateKey, now, ToMetadata(entry));
            }

            envelopeSnapshot = (byte[])entry.EncryptedEnvelope.Clone();
            kind = entry.Kind;
        }

        // Perform PBKDF2 + AES-256-GCM decryption outside the store lock to keep HTTP/UI responsive.
        byte[] plaintext;
        try
        {
            plaintext = VaultCipher.DecryptBytes(envelopeSnapshot, pin);
        }
        catch (AuthenticationTagMismatchException)
        {
            lock (_sync)
            {
                DropMetadata? meta = _drops.TryGetValue(dropId, out DropEntry? e) ? ToMetadata(e) : null;
                return RecordFailedAttemptLocked(rateKey, _timeProvider.GetUtcNow(), meta);
            }
        }
        catch (InvalidDataException)
        {
            return new DropUnlockResult(
                DropAccessStatus.IntegrityError,
                ErrorMessage: "Stored encrypted envelope is corrupted.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelopeSnapshot);
        }

        string decryptedSha256 = VaultCipher.ComputeSha256Hex(plaintext);

        lock (_sync)
        {
            DateTimeOffset commitTime = _timeProvider.GetUtcNow();
            if (!_drops.TryGetValue(dropId, out DropEntry? entry))
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return new DropUnlockResult(DropAccessStatus.NotFound, ErrorMessage: "Drop not found.");
            }

            RefreshExpirationLocked(entry, commitTime);
            if (entry.IsExpired)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return new DropUnlockResult(
                    DropAccessStatus.Expired,
                    Metadata: ToMetadata(entry),
                    ErrorMessage: "Drop expired before decryption completed.");
            }

            if (entry.IsBurned)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return new DropUnlockResult(
                    DropAccessStatus.Burned,
                    Metadata: ToMetadata(entry),
                    ErrorMessage: "Drop was already consumed by another request.");
            }

            if (!string.Equals(decryptedSha256, entry.OriginalSha256Hex, StringComparison.Ordinal))
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return new DropUnlockResult(
                    DropAccessStatus.IntegrityError,
                    Metadata: ToMetadata(entry),
                    ErrorMessage: "Post-decryption SHA-256 integrity verification failed.");
            }

            // Reset rate limiter for this client on successful authentication
            _rateLimits.Remove(rateKey);

            entry.DownloadCount++;
            if (entry.MaxDownloads > 0 && entry.DownloadCount >= entry.MaxDownloads)
            {
                entry.IsBurned = true;
                entry.ScrubEnvelope();
            }

            DropMetadata updatedMeta = ToMetadata(entry);
            string? noteText = kind == DropKind.Note ? Encoding.UTF8.GetString(plaintext) : null;

            return new DropUnlockResult(
                DropAccessStatus.Success,
                PlaintextBytes: plaintext,
                PlaintextNote: noteText,
                Metadata: updatedMeta,
                RemainingPinAttempts: _maxPinAttempts);
        }
    }

    /// <summary>
    /// Verifies a receive-mode PIN with the same per-client brute-force rate limiting.
    /// </summary>
    public DropUnlockResult VerifyReceivePin(string expectedPin, string providedPin, string clientKey)
    {
        string normalizedClient = string.IsNullOrWhiteSpace(clientKey) ? "anonymous" : clientKey.Trim();
        string rateKey = $"receive:{normalizedClient}";
        DateTimeOffset now = _timeProvider.GetUtcNow();

        lock (_sync)
        {
            if (TryGetLockoutRemainingLocked(rateKey, now, out TimeSpan retryAfter))
            {
                return new DropUnlockResult(
                    DropAccessStatus.RateLimited,
                    RemainingPinAttempts: 0,
                    RetryAfter: retryAfter,
                    ErrorMessage: $"Too many failed PIN attempts. Try again in {Math.Ceiling(retryAfter.TotalSeconds)}s.");
            }

            if (!string.IsNullOrWhiteSpace(providedPin) &&
                PinGenerator.FixedTimeVerifySecret(expectedPin, providedPin))
            {
                _rateLimits.Remove(rateKey);
                return new DropUnlockResult(DropAccessStatus.Success, RemainingPinAttempts: _maxPinAttempts);
            }

            return RecordFailedAttemptLocked(rateKey, now, metadata: null);
        }
    }

    /// <summary>
    /// Scrubs and marks all expired drops in the store. Returns the number of newly expired drops scrubbed.
    /// </summary>
    public int PurgeExpired()
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        int purged = 0;

        lock (_sync)
        {
            foreach (DropEntry entry in _drops.Values)
            {
                if (!entry.IsExpired && now >= entry.ExpiresAtUtc)
                {
                    entry.IsExpired = true;
                    entry.ScrubEnvelope();
                    purged++;
                }
            }
        }

        return purged;
    }

    /// <summary>
    /// Sanitizes an untrusted filename to prevent path traversal or invalid filesystem characters.
    /// </summary>
    public static string SanitizeFileName(string rawFileName)
    {
        string normalized = rawFileName.Replace('\\', '/');
        string baseName = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "drop.bin";

        char[] invalidChars = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(baseName.Length);
        foreach (char ch in baseName)
        {
            if (ch < 32 || Array.IndexOf(invalidChars, ch) >= 0)
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(ch);
            }
        }

        string cleaned = sb.ToString().Trim().Trim('.');
        return string.IsNullOrWhiteSpace(cleaned) ? "drop.bin" : cleaned;
    }

    public static string GuessContentType(string fileName)
    {
        string ext = Path.GetExtension(fileName).ToLowerInvariant();
        return ext switch
        {
            ".txt" or ".log" or ".md" or ".csv" => "text/plain; charset=utf-8",
            ".json" => "application/json; charset=utf-8",
            ".xml" => "application/xml; charset=utf-8",
            ".pdf" => "application/pdf",
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".gif" => "image/gif",
            ".webp" => "image/webp",
            ".svg" => "image/svg+xml",
            ".mp4" => "video/mp4",
            ".webm" => "video/webm",
            ".mp3" => "audio/mpeg",
            ".wav" => "audio/wav",
            ".zip" => "application/zip",
            ".gz" or ".tgz" => "application/gzip",
            ".tar" => "application/x-tar",
            ".7z" => "application/x-7z-compressed",
            ".lvdrop" => "application/vnd.lan-vault-drop",
            _ => "application/octet-stream",
        };
    }

    private DropMetadata RegisterEntry(
        DropKind kind,
        string fileName,
        string contentType,
        long originalSizeBytes,
        string sha256,
        byte[] envelope,
        TimeSpan ttl,
        int maxDownloads)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_sync)
        {
            string id;
            do
            {
                id = PinGenerator.GenerateDropId();
            }
            while (_drops.ContainsKey(id));

            var entry = new DropEntry
            {
                Id = id,
                Kind = kind,
                FileName = fileName,
                ContentType = contentType,
                OriginalSizeBytes = originalSizeBytes,
                OriginalSha256Hex = sha256,
                CreatedAtUtc = now,
                ExpiresAtUtc = now.Add(ttl),
                MaxDownloads = maxDownloads,
                EncryptedEnvelope = envelope,
            };

            _drops[id] = entry;
            return ToMetadata(entry);
        }
    }

    private bool TryGetLockoutRemainingLocked(string rateKey, DateTimeOffset now, out TimeSpan retryAfter)
    {
        if (_rateLimits.TryGetValue(rateKey, out AttemptTracker? tracker) &&
            tracker.LockedUntilUtc is { } lockedUntil)
        {
            if (now < lockedUntil)
            {
                retryAfter = lockedUntil - now;
                return true;
            }

            // Lockout window elapsed; reset tracker cleanly
            tracker.FailedAttempts = 0;
            tracker.LockedUntilUtc = null;
        }

        retryAfter = TimeSpan.Zero;
        return false;
    }

    private DropUnlockResult RecordFailedAttemptLocked(
        string rateKey,
        DateTimeOffset now,
        DropMetadata? metadata)
    {
        if (!_rateLimits.TryGetValue(rateKey, out AttemptTracker? tracker))
        {
            tracker = new AttemptTracker();
            _rateLimits[rateKey] = tracker;
        }

        tracker.FailedAttempts++;

        if (tracker.FailedAttempts >= _maxPinAttempts)
        {
            tracker.LockedUntilUtc = now.Add(_lockoutDuration);
            return new DropUnlockResult(
                DropAccessStatus.RateLimited,
                Metadata: metadata,
                RemainingPinAttempts: 0,
                RetryAfter: _lockoutDuration,
                ErrorMessage: $"Too many failed PIN attempts. Locked out for {Math.Ceiling(_lockoutDuration.TotalSeconds)}s.");
        }

        int remaining = _maxPinAttempts - tracker.FailedAttempts;
        return new DropUnlockResult(
            DropAccessStatus.InvalidPin,
            Metadata: metadata,
            RemainingPinAttempts: remaining,
            ErrorMessage: $"Incorrect PIN. {remaining} attempt(s) remaining before temporary lockout.");
    }

    private static void RefreshExpirationLocked(DropEntry entry, DateTimeOffset now)
    {
        if (!entry.IsExpired && !entry.IsBurned && now >= entry.ExpiresAtUtc)
        {
            entry.IsExpired = true;
            entry.ScrubEnvelope();
        }
    }

    private static DropMetadata ToMetadata(DropEntry entry)
    {
        DropStatus status = entry.IsBurned
            ? DropStatus.Burned
            : entry.IsExpired
                ? DropStatus.Expired
                : DropStatus.Active;

        return new DropMetadata(
            entry.Id,
            entry.Kind,
            entry.FileName,
            entry.ContentType,
            entry.OriginalSizeBytes,
            entry.OriginalSha256Hex,
            entry.CreatedAtUtc,
            entry.ExpiresAtUtc,
            entry.MaxDownloads,
            entry.DownloadCount,
            status);
    }

    private static void ValidateDropParameters(TimeSpan ttl, int maxDownloads)
    {
        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be greater than zero.");
        }

        if (maxDownloads < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDownloads), "Max downloads cannot be negative.");
        }
    }
}
