using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanVaultDrop.Core;
using LanVaultDrop.Crypto;
using LanVaultDrop.Network;
using LanVaultDrop.Qr;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace LanVaultDrop.Server;

public sealed record DropServerOptions
{
    public IPAddress BindAddress { get; init; } = IPAddress.Any;
    public int Port { get; init; } = 8765;
    public string? PublicHost { get; init; }
    public string? PrimaryDropId { get; init; }
    public bool EnableReceive { get; init; }
    public string? ReceivePin { get; init; }
    public string? ReceiveOutputDirectory { get; init; }
    public bool EncryptReceivedFilesAtRest { get; init; }
    public long MaxUploadBytes { get; init; } = 512L * 1024 * 1024;
    public Action<DropMetadata, string>? OnDropUnlocked { get; init; }
    public Action<ReceivedUploadRecord, string>? OnUploadReceived { get; init; }
}

/// <summary>
/// Embedded Kestrel LAN HTTP server hosting the mobile-first Web UI and encrypted drop API.
/// Requires zero external NuGet dependencies and binds directly to TCP sockets without Windows URLACL elevation.
/// </summary>
public sealed class DropHttpServer : IAsyncDisposable
{
    private sealed record UnlockRequest(string? Pin);

    private readonly DropStore _store;
    private readonly DropServerOptions _options;
    private readonly Lock _fileSaveLock = new();
    private WebApplication? _app;

    public int BoundPort { get; private set; }
    public string BaseUrl { get; private set; } = string.Empty;
    public string ShareUrl { get; private set; } = string.Empty;

    public DropHttpServer(DropStore store, DropServerOptions options)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (_options.EnableReceive)
        {
            if (string.IsNullOrWhiteSpace(_options.ReceivePin))
            {
                throw new ArgumentException("ReceivePin is required when EnableReceive is true.", nameof(options));
            }

            if (string.IsNullOrWhiteSpace(_options.ReceiveOutputDirectory))
            {
                throw new ArgumentException("ReceiveOutputDirectory is required when EnableReceive is true.", nameof(options));
            }
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (_app is not null)
        {
            throw new InvalidOperationException("Server is already running.");
        }

        if (_options.EnableReceive && !string.IsNullOrWhiteSpace(_options.ReceiveOutputDirectory))
        {
            Directory.CreateDirectory(_options.ReceiveOutputDirectory);
        }

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = _options.MaxUploadBytes;
            kestrel.Listen(_options.BindAddress, _options.Port);
        });

        builder.Services.Configure<FormOptions>(form =>
        {
            form.MultipartBodyLengthLimit = _options.MaxUploadBytes;
        });

        WebApplication app = builder.Build();

        // Security headers on every response
        app.Use(async (context, next) =>
        {
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["X-Frame-Options"] = "DENY";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            context.Response.Headers["Cache-Control"] = "no-store";
            await next();
        });

        MapEndpoints(app);

        await app.StartAsync(cancellationToken);
        _app = app;

        IServer server = app.Services.GetRequiredService<IServer>();
        IServerAddressesFeature? addressesFeature = server.Features.Get<IServerAddressesFeature>();
        string? boundAddress = addressesFeature?.Addresses.FirstOrDefault();

        BoundPort = boundAddress is not null && Uri.TryCreate(boundAddress, UriKind.Absolute, out Uri? parsedUri)
            ? parsedUri.Port
            : _options.Port;

        string publicHost = !string.IsNullOrWhiteSpace(_options.PublicHost)
            ? _options.PublicHost
            : IPAddress.IsLoopback(_options.BindAddress)
                ? "127.0.0.1"
                : LanAddressResolver.GetPreferredLanIPv4();

        BaseUrl = $"http://{publicHost}:{BoundPort}";
        ShareUrl = !string.IsNullOrWhiteSpace(_options.PrimaryDropId)
            ? $"{BaseUrl}/d/{_options.PrimaryDropId}"
            : _options.EnableReceive
                ? $"{BaseUrl}/receive"
                : BaseUrl;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_app is not null)
        {
            await _app.StopAsync(cancellationToken);
            await _app.DisposeAsync();
            _app = null;
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync());

    private void MapEndpoints(WebApplication app)
    {
        app.MapGet("/api/health", () =>
        {
            string mode = (!string.IsNullOrWhiteSpace(_options.PrimaryDropId), _options.EnableReceive) switch
            {
                (true, true) => "send+receive",
                (true, false) => "send",
                (false, true) => "receive",
                _ => "idle",
            };

            return Results.Json(new
            {
                status = "ok",
                mode,
                version = "1.0.0",
            });
        });

        app.MapGet("/", (HttpContext ctx) =>
        {
            if (!string.IsNullOrWhiteSpace(_options.PrimaryDropId))
            {
                return RenderDropHtmlResult(_options.PrimaryDropId);
            }

            if (_options.EnableReceive)
            {
                return RenderReceiveHtmlResult();
            }

            return Results.Content(
                WebUiTemplates.RenderNotFoundPage("No active vault drop is configured on this server."),
                "text/html; charset=utf-8",
                statusCode: StatusCodes.Status404NotFound);
        });

        app.MapGet("/d/{id}", (string id) => RenderDropHtmlResult(id));

        app.MapGet("/receive", () =>
        {
            if (!_options.EnableReceive)
            {
                return Results.Content(
                    WebUiTemplates.RenderNotFoundPage("Receive mode is not enabled for this session."),
                    "text/html; charset=utf-8",
                    statusCode: StatusCodes.Status404NotFound);
            }

            return RenderReceiveHtmlResult();
        });

        app.MapGet("/api/qr", (HttpRequest req) =>
        {
            string text = req.Query["text"].ToString();
            if (string.IsNullOrWhiteSpace(text))
            {
                text = ShareUrl;
            }

            try
            {
                QrMatrix matrix = QrEncoder.Encode(text);
                string svg = matrix.RenderSvg(quietZone: 4, moduleSize: 8);
                return Results.Content(svg, "image/svg+xml; charset=utf-8");
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status400BadRequest);
            }
        });

        app.MapGet("/api/drops/{id}/meta", (string id) =>
        {
            DropMetadata? meta = _store.GetMetadata(id);
            if (meta is null)
            {
                return Results.Json(new { error = "Drop not found." }, statusCode: StatusCodes.Status404NotFound);
            }

            return Results.Json(new
            {
                id = meta.Id,
                kind = meta.Kind.ToString().ToLowerInvariant(),
                fileName = meta.FileName,
                contentType = meta.ContentType,
                sizeBytes = meta.OriginalSizeBytes,
                sha256 = meta.Sha256Hex,
                createdAtUtc = meta.CreatedAtUtc,
                expiresAtUtc = meta.ExpiresAtUtc,
                maxDownloads = meta.MaxDownloads,
                downloadCount = meta.DownloadCount,
                remainingDownloads = meta.RemainingDownloads,
                burnAfterRead = meta.BurnAfterRead,
                status = meta.Status.ToString().ToLowerInvariant(),
            });
        });

        app.MapPost("/api/drops/{id}/unlock", async (string id, HttpContext ctx) =>
        {
            UnlockRequest? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<UnlockRequest>(
                    ctx.Request.Body,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true },
                    ctx.RequestAborted);
            }
            catch (JsonException)
            {
                return Results.Json(new { error = "Invalid JSON payload." }, statusCode: StatusCodes.Status400BadRequest);
            }

            string pin = body?.Pin ?? string.Empty;
            string clientKey = GetClientKey(ctx);

            DropUnlockResult result = _store.UnlockAndConsume(id, pin, clientKey);

            switch (result.Status)
            {
                case DropAccessStatus.NotFound:
                    return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status404NotFound);

                case DropAccessStatus.Expired:
                case DropAccessStatus.Burned:
                    return Results.Json(
                        new
                        {
                            error = result.ErrorMessage,
                            status = result.Status.ToString().ToLowerInvariant(),
                        },
                        statusCode: StatusCodes.Status410Gone);

                case DropAccessStatus.InvalidPin:
                    return Results.Json(
                        new
                        {
                            error = result.ErrorMessage,
                            remainingAttempts = result.RemainingPinAttempts,
                        },
                        statusCode: StatusCodes.Status401Unauthorized);

                case DropAccessStatus.RateLimited:
                    int retrySec = Math.Max(1, (int)Math.Ceiling(result.RetryAfter?.TotalSeconds ?? 60));
                    ctx.Response.Headers["Retry-After"] = retrySec.ToString(CultureInfo.InvariantCulture);
                    return Results.Json(
                        new
                        {
                            error = result.ErrorMessage,
                            retryAfterSeconds = retrySec,
                        },
                        statusCode: StatusCodes.Status429TooManyRequests);

                case DropAccessStatus.IntegrityError:
                    return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status500InternalServerError);

                case DropAccessStatus.Success:
                    DropMetadata meta = result.Metadata!;
                    _options.OnDropUnlocked?.Invoke(meta, clientKey);

                    if (meta.Kind == DropKind.Note)
                    {
                        return Results.Json(new
                        {
                            id = meta.Id,
                            fileName = meta.FileName,
                            note = result.PlaintextNote,
                            sha256 = meta.Sha256Hex,
                            remainingDownloads = meta.RemainingDownloads,
                            burned = meta.Status == DropStatus.Burned,
                        });
                    }

                    var disposition = new ContentDispositionHeaderValue("attachment");
                    disposition.SetHttpFileName(meta.FileName);
                    ctx.Response.Headers[HeaderNames.ContentDisposition] = disposition.ToString();
                    ctx.Response.Headers["X-Content-SHA256"] = meta.Sha256Hex;
                    ctx.Response.Headers["X-Drop-Burned"] = meta.Status == DropStatus.Burned ? "true" : "false";
                    if (meta.RemainingDownloads is int remaining)
                    {
                        ctx.Response.Headers["X-Remaining-Downloads"] = remaining.ToString(CultureInfo.InvariantCulture);
                    }

                    byte[] payload = result.PlaintextBytes!;
                    return Results.Bytes(payload, meta.ContentType);

                default:
                    return Results.StatusCode(StatusCodes.Status500InternalServerError);
            }
        });

        app.MapPost("/api/receive/upload", async (HttpContext ctx) =>
        {
            if (!_options.EnableReceive ||
                string.IsNullOrWhiteSpace(_options.ReceivePin) ||
                string.IsNullOrWhiteSpace(_options.ReceiveOutputDirectory))
            {
                return Results.Json(new { error = "Receive mode is disabled." }, statusCode: StatusCodes.Status404NotFound);
            }

            if (!ctx.Request.HasFormContentType)
            {
                return Results.Json(
                    new { error = "Expected multipart/form-data request." },
                    statusCode: StatusCodes.Status400BadRequest);
            }

            IFormCollection form = await ctx.Request.ReadFormAsync(ctx.RequestAborted);
            string providedPin = form["pin"].ToString();
            string clientKey = GetClientKey(ctx);

            DropUnlockResult auth = _store.VerifyReceivePin(_options.ReceivePin, providedPin, clientKey);
            if (auth.Status == DropAccessStatus.RateLimited)
            {
                int retrySec = Math.Max(1, (int)Math.Ceiling(auth.RetryAfter?.TotalSeconds ?? 60));
                ctx.Response.Headers["Retry-After"] = retrySec.ToString(CultureInfo.InvariantCulture);
                return Results.Json(
                    new { error = auth.ErrorMessage, retryAfterSeconds = retrySec },
                    statusCode: StatusCodes.Status429TooManyRequests);
            }

            if (auth.Status != DropAccessStatus.Success)
            {
                return Results.Json(
                    new { error = auth.ErrorMessage, remainingAttempts = auth.RemainingPinAttempts },
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            IFormFile? uploadedFile = form.Files.GetFile("file") ?? form.Files.FirstOrDefault();
            string noteText = form["note"].ToString();

            if (uploadedFile is null && string.IsNullOrWhiteSpace(noteText))
            {
                return Results.Json(
                    new { error = "Provide either a 'file' or a 'note' field." },
                    statusCode: StatusCodes.Status400BadRequest);
            }

            bool isNote = uploadedFile is null;
            string rawName = isNote
                ? $"note-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.txt"
                : uploadedFile!.FileName;

            string safeName = DropStore.SanitizeFileName(rawName);
            if (_options.EncryptReceivedFilesAtRest && !safeName.EndsWith(".lvdrop", StringComparison.OrdinalIgnoreCase))
            {
                safeName += ".lvdrop";
            }

            byte[] rawBytes;
            if (isNote)
            {
                rawBytes = Encoding.UTF8.GetBytes(noteText);
            }
            else
            {
                if (uploadedFile!.Length > _options.MaxUploadBytes)
                {
                    return Results.Json(
                        new { error = $"File exceeds max allowed size ({_options.MaxUploadBytes} bytes)." },
                        statusCode: StatusCodes.Status413PayloadTooLarge);
                }

                await using var ms = new MemoryStream((int)Math.Min(uploadedFile.Length, int.MaxValue));
                await uploadedFile.CopyToAsync(ms, ctx.RequestAborted);
                rawBytes = ms.ToArray();
            }

            string sha256 = VaultCipher.ComputeSha256Hex(rawBytes);
            byte[] bytesToPersist = _options.EncryptReceivedFilesAtRest
                ? VaultCipher.EncryptBytes(rawBytes, _options.ReceivePin)
                : rawBytes;

            string finalPath;
            string finalFileName;
            try
            {
                (finalPath, finalFileName) = ReserveUniqueOutputPath(_options.ReceiveOutputDirectory, safeName);
                await File.WriteAllBytesAsync(finalPath, bytesToPersist, ctx.RequestAborted);
            }
            finally
            {
                if (_options.EncryptReceivedFilesAtRest)
                {
                    CryptographicOperations.ZeroMemory(rawBytes);
                }
            }

            var record = new ReceivedUploadRecord(
                finalFileName,
                finalPath,
                rawBytes.Length,
                sha256,
                isNote,
                _options.EncryptReceivedFilesAtRest,
                DateTimeOffset.UtcNow);

            _options.OnUploadReceived?.Invoke(record, clientKey);

            return Results.Json(
                new
                {
                    savedFileName = record.SavedFileName,
                    sizeBytes = record.SizeBytes,
                    sha256 = record.Sha256Hex,
                    isNote = record.IsNote,
                    encryptedAtRest = record.EncryptedAtRest,
                },
                statusCode: StatusCodes.Status201Created);
        });
    }

    private IResult RenderDropHtmlResult(string dropId)
    {
        DropMetadata? meta = _store.GetMetadata(dropId);
        if (meta is null)
        {
            return Results.Content(
                WebUiTemplates.RenderNotFoundPage($"Drop '{dropId}' does not exist or was purged."),
                "text/html; charset=utf-8",
                statusCode: StatusCodes.Status404NotFound);
        }

        string dropUrl = $"{BaseUrl}/d/{meta.Id}";
        string qrSvg = QrEncoder.Encode(dropUrl).RenderSvg(quietZone: 4, moduleSize: 6);
        string html = WebUiTemplates.RenderDropPage(meta, dropUrl, qrSvg, _options.EnableReceive);
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private IResult RenderReceiveHtmlResult()
    {
        string receiveUrl = $"{BaseUrl}/receive";
        string qrSvg = QrEncoder.Encode(receiveUrl).RenderSvg(quietZone: 4, moduleSize: 6);
        string html = WebUiTemplates.RenderReceivePage(receiveUrl, qrSvg, _options.EncryptReceivedFilesAtRest);
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private (string FullPath, string FileName) ReserveUniqueOutputPath(string outputDir, string sanitizedName)
    {
        string fullRoot = Path.GetFullPath(outputDir);
        string rootWithSep = fullRoot.EndsWith(Path.DirectorySeparatorChar)
            ? fullRoot
            : fullRoot + Path.DirectorySeparatorChar;

        lock (_fileSaveLock)
        {
            Directory.CreateDirectory(fullRoot);

            string stem = Path.GetFileNameWithoutExtension(sanitizedName);
            string ext = Path.GetExtension(sanitizedName);

            for (int attempt = 0; attempt < 10_000; attempt++)
            {
                string candidateName = attempt == 0 ? sanitizedName : $"{stem} ({attempt}){ext}";
                string candidatePath = Path.GetFullPath(Path.Combine(fullRoot, candidateName));

                if (!candidatePath.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Resolved output path escapes target directory.");
                }

                if (!File.Exists(candidatePath))
                {
                    // Touch placeholder atomically under lock so concurrent uploads never collide
                    using FileStream fs = new(candidatePath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    return (candidatePath, candidateName);
                }
            }

            throw new IOException("Unable to allocate a unique output file name.");
        }
    }

    private static string GetClientKey(HttpContext context) =>
        context.Connection.RemoteIpAddress?.ToString() ?? "local";
}
