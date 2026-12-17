using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using LanVaultDrop.Core;
using LanVaultDrop.Crypto;
using LanVaultDrop.Qr;
using LanVaultDrop.Server;

namespace LanVaultDrop.Cli;

/// <summary>
/// Command-line dispatcher for LAN Vault Drop.
/// </summary>
public sealed class CliRunner
{
    public const string Version = "1.0.0";

    private readonly TextWriter _out;
    private readonly TextWriter _err;

    public CliRunner(TextWriter? stdout = null, TextWriter? stderr = null)
    {
        _out = stdout ?? Console.Out;
        _err = stderr ?? Console.Error;
    }

    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            PrintUsage();
            return 0;
        }

        if (args[0] is "--version" or "-v" or "version")
        {
            _out.WriteLine($"lan-vault-drop {Version}");
            return 0;
        }

        string command = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        try
        {
            return command switch
            {
                "send" => await RunSendAsync(rest, cancellationToken),
                "note" => await RunNoteAsync(rest, cancellationToken),
                "receive" => await RunReceiveAsync(rest, cancellationToken),
                "encrypt" => RunEncrypt(rest),
                "decrypt" => RunDecrypt(rest),
                "inspect" => RunInspect(rest),
                "qr" => RunQr(rest),
                _ => Fail($"Unknown command '{args[0]}'. Run 'lan-vault-drop --help' for usage."),
            };
        }
        catch (OperationCanceledException)
        {
            _out.WriteLine();
            _out.WriteLine("[INFO] Shutdown requested. Vault memory cleared.");
            return 0;
        }
        catch (AuthenticationTagMismatchException)
        {
            return Fail("Decryption failed: wrong PIN or the .lvdrop envelope was tampered with (GCM tag mismatch).");
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException or FileNotFoundException or IOException)
        {
            return Fail(ex.Message);
        }
    }

    private async Task<int> RunSendAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop send <file-path> [--pin 123456] [--port 8765] [--max-downloads 1] [--ttl 15] [--bind 0.0.0.0] [--no-auto-exit]");
            return args.Length == 0 ? 1 : 0;
        }

        ParsedOptions opts = ParseOptions(args);
        if (opts.Positionals.Count < 1)
        {
            return Fail("Missing <file-path>. Usage: lan-vault-drop send <file-path> [options]");
        }

        string filePath = opts.Positionals[0];
        if (!File.Exists(filePath))
        {
            return Fail($"File not found: '{filePath}'.");
        }

        string pin = opts.GetString("pin") ?? PinGenerator.GenerateNumericPin(6);
        int port = opts.GetInt("port", 8765, min: 0, max: 65535);
        int maxDownloads = opts.GetInt("max-downloads", 1, min: 0, max: 1000);
        int ttlMinutes = opts.GetInt("ttl", 15, min: 1, max: 1440);
        IPAddress bindAddr = ParseBindAddress(opts.GetString("bind") ?? "0.0.0.0");
        bool autoExit = !opts.HasFlag("no-auto-exit");

        byte[] plaintext = await File.ReadAllBytesAsync(filePath, ct);
        DropStore store = new();
        DropMetadata meta;
        try
        {
            meta = store.CreateFileDrop(
                Path.GetFileName(filePath),
                plaintext,
                pin,
                TimeSpan.FromMinutes(ttlMinutes),
                maxDownloads);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        return await HostDropSessionAsync(store, meta, pin, bindAddr, port, autoExit, ct);
    }

    private async Task<int> RunNoteAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop note \"<text>\" [--pin 123456] [--port 8765] [--max-downloads 1] [--ttl 15] [--bind 0.0.0.0] [--no-auto-exit]");
            return args.Length == 0 ? 1 : 0;
        }

        ParsedOptions opts = ParseOptions(args);
        if (opts.Positionals.Count < 1)
        {
            return Fail("Missing note text. Usage: lan-vault-drop note \"<text>\" [options]");
        }

        string noteText = opts.Positionals[0];
        string pin = opts.GetString("pin") ?? PinGenerator.GenerateNumericPin(6);
        int port = opts.GetInt("port", 8765, min: 0, max: 65535);
        int maxDownloads = opts.GetInt("max-downloads", 1, min: 0, max: 1000);
        int ttlMinutes = opts.GetInt("ttl", 15, min: 1, max: 1440);
        IPAddress bindAddr = ParseBindAddress(opts.GetString("bind") ?? "0.0.0.0");
        bool autoExit = !opts.HasFlag("no-auto-exit");

        DropStore store = new();
        DropMetadata meta = store.CreateNoteDrop(
            noteText,
            pin,
            TimeSpan.FromMinutes(ttlMinutes),
            maxDownloads);

        return await HostDropSessionAsync(store, meta, pin, bindAddr, port, autoExit, ct);
    }

    private async Task<int> RunReceiveAsync(string[] args, CancellationToken ct)
    {
        if (args.Length > 0 && IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop receive [--out ./downloads] [--pin 123456] [--port 8765] [--bind 0.0.0.0] [--encrypt-saved]");
            return 0;
        }

        ParsedOptions opts = ParseOptions(args);
        string outDir = Path.GetFullPath(opts.GetString("out") ?? "./downloads");
        string pin = opts.GetString("pin") ?? PinGenerator.GenerateNumericPin(6);
        int port = opts.GetInt("port", 8765, min: 0, max: 65535);
        IPAddress bindAddr = ParseBindAddress(opts.GetString("bind") ?? "0.0.0.0");
        bool encryptSaved = opts.HasFlag("encrypt-saved");

        DropStore store = new();
        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = bindAddr,
                Port = port,
                EnableReceive = true,
                ReceivePin = pin,
                ReceiveOutputDirectory = outDir,
                EncryptReceivedFilesAtRest = encryptSaved,
                OnUploadReceived = (record, client) =>
                {
                    string kind = record.IsNote ? "NOTE" : "FILE";
                    string encTag = record.EncryptedAtRest ? " [AES-256-GCM .lvdrop]" : string.Empty;
                    _out.WriteLine($"[RECEIVED {kind}] {record.SavedFileName} ({WebUiTemplates.FormatBytes(record.SizeBytes)}){encTag} from {client}");
                    _out.WriteLine($"                SHA-256: {record.Sha256Hex}");
                },
            });

        await server.StartAsync(ct);

        _out.WriteLine();
        _out.WriteLine("╔════════════════════════════════════════════════════════════╗");
        _out.WriteLine("║               LAN VAULT DROP · RECEIVE MODE                ║");
        _out.WriteLine("╚════════════════════════════════════════════════════════════╝");
        _out.WriteLine($"  Open on phone : {server.ShareUrl}");
        _out.WriteLine($"  Vault PIN     : {pin}");
        _out.WriteLine($"  Save folder   : {outDir}");
        _out.WriteLine($"  At-rest mode  : {(encryptSaved ? "AES-256-GCM (.lvdrop envelopes)" : "Plaintext files")}");
        _out.WriteLine();
        _out.WriteLine(QrEncoder.Encode(server.ShareUrl).RenderTerminal(quietZone: 2));
        _out.WriteLine();
        _out.WriteLine("Waiting for incoming files or notes... Press Ctrl+C to stop.");

        await WaitForCancellationAsync(ct);
        return 0;
    }

    private int RunEncrypt(string[] args)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop encrypt <in-file> <out-file> --pin <pin>");
            return args.Length == 0 ? 1 : 0;
        }

        ParsedOptions opts = ParseOptions(args);
        if (opts.Positionals.Count < 2)
        {
            return Fail("Usage: lan-vault-drop encrypt <in-file> <out-file> --pin <pin>");
        }

        string inputPath = opts.Positionals[0];
        string outputPath = opts.Positionals[1];
        string? pin = opts.GetString("pin");
        if (string.IsNullOrWhiteSpace(pin))
        {
            return Fail("Missing required option '--pin <pin>'.");
        }

        VaultCipher.EncryptFile(inputPath, outputPath, pin);

        long inLen = new FileInfo(inputPath).Length;
        long outLen = new FileInfo(outputPath).Length;
        _out.WriteLine($"Encrypted '{inputPath}' ({WebUiTemplates.FormatBytes(inLen)}) -> '{outputPath}' ({WebUiTemplates.FormatBytes(outLen)})");
        _out.WriteLine("Cipher  : AES-256-GCM + PBKDF2-SHA256 (150,000 iterations) | Format: LVD1");
        return 0;
    }

    private int RunDecrypt(string[] args)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop decrypt <in-file> <out-file> --pin <pin>");
            return args.Length == 0 ? 1 : 0;
        }

        ParsedOptions opts = ParseOptions(args);
        if (opts.Positionals.Count < 2)
        {
            return Fail("Usage: lan-vault-drop decrypt <in-file> <out-file> --pin <pin>");
        }

        string inputPath = opts.Positionals[0];
        string outputPath = opts.Positionals[1];
        string? pin = opts.GetString("pin");
        if (string.IsNullOrWhiteSpace(pin))
        {
            return Fail("Missing required option '--pin <pin>'.");
        }

        VaultCipher.DecryptFile(inputPath, outputPath, pin);

        byte[] decrypted = File.ReadAllBytes(outputPath);
        string sha256 = VaultCipher.ComputeSha256Hex(decrypted);
        _out.WriteLine($"Decrypted '{inputPath}' -> '{outputPath}' ({WebUiTemplates.FormatBytes(decrypted.Length)})");
        _out.WriteLine($"SHA-256 : {sha256}");
        return 0;
    }

    private int RunInspect(string[] args)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop inspect <lvdrop-file>");
            return args.Length == 0 ? 1 : 0;
        }

        string filePath = args[0];
        if (!File.Exists(filePath))
        {
            return Fail($"File not found: '{filePath}'.");
        }

        byte[] data = File.ReadAllBytes(filePath);
        VaultEnvelopeHeader header = VaultCipher.InspectHeader(data);

        _out.WriteLine($"File       : {filePath}");
        _out.WriteLine($"Magic      : {header.Magic}");
        _out.WriteLine($"Version    : 0x{header.Version:X2}");
        _out.WriteLine(string.Create(CultureInfo.InvariantCulture, $"KDF        : PBKDF2-HMAC-SHA256 ({VaultCipher.Pbkdf2Iterations:N0} iterations)"));
        _out.WriteLine($"Cipher     : AES-256-GCM (128-bit tag)");
        _out.WriteLine($"Salt       : {Convert.ToHexStringLower(header.Salt)}");
        _out.WriteLine($"Nonce      : {Convert.ToHexStringLower(header.Nonce)}");
        _out.WriteLine($"Auth Tag   : {Convert.ToHexStringLower(header.Tag)}");
        _out.WriteLine($"Payload    : {header.CiphertextLength} bytes ({WebUiTemplates.FormatBytes(header.CiphertextLength)})");
        return 0;
    }

    private int RunQr(string[] args)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            _out.WriteLine("Usage: lan-vault-drop qr \"<text>\" [--no-invert] [--svg <out.svg>]");
            return args.Length == 0 ? 1 : 0;
        }

        ParsedOptions opts = ParseOptions(args);
        if (opts.Positionals.Count < 1)
        {
            return Fail("Missing <text>. Usage: lan-vault-drop qr \"<text>\" [--no-invert] [--svg <out.svg>]");
        }

        string text = opts.Positionals[0];
        bool invert = !opts.HasFlag("no-invert");
        string? svgOut = opts.GetString("svg");

        QrMatrix matrix = QrEncoder.Encode(text);
        _out.WriteLine(matrix.RenderTerminal(quietZone: 2, invertForDarkTerminal: invert));
        _out.WriteLine();
        _out.WriteLine($"QR Version {matrix.Version}-L ({matrix.Size}x{matrix.Size}, mask {matrix.MaskPattern})");

        if (!string.IsNullOrWhiteSpace(svgOut))
        {
            string svg = matrix.RenderSvg(quietZone: 4, moduleSize: 8);
            string? dir = Path.GetDirectoryName(Path.GetFullPath(svgOut));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(svgOut, svg);
            _out.WriteLine($"Saved SVG -> {svgOut}");
        }

        return 0;
    }

    private async Task<int> HostDropSessionAsync(
        DropStore store,
        DropMetadata meta,
        string pin,
        IPAddress bindAddr,
        int port,
        bool autoExit,
        CancellationToken ct)
    {
        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = bindAddr,
                Port = port,
                PrimaryDropId = meta.Id,
                OnDropUnlocked = (updated, client) =>
                {
                    _out.WriteLine($"[UNLOCKED] {updated.FileName} downloaded by {client} ({updated.DownloadCount}/{(updated.MaxDownloads == 0 ? "∞" : updated.MaxDownloads)})");
                    if (updated.Status == DropStatus.Burned)
                    {
                        _out.WriteLine("[BURNED]   Max downloads reached. Encrypted envelope wiped from memory.");
                        if (autoExit)
                        {
                            _ = Task.Run(async () =>
                            {
                                await Task.Delay(1500, CancellationToken.None);
                                sessionCts.Cancel();
                            }, CancellationToken.None);
                        }
                    }
                },
            });

        await server.StartAsync(ct);

        string kindTitle = meta.Kind == DropKind.Note ? "ENCRYPTED NOTE DROP" : "ENCRYPTED FILE DROP";
        string policy = meta.MaxDownloads == 1
            ? "Burn after 1st download"
            : meta.MaxDownloads == 0
                ? "Unlimited downloads until TTL"
                : $"Up to {meta.MaxDownloads} downloads";

        _out.WriteLine();
        _out.WriteLine("╔════════════════════════════════════════════════════════════╗");
        _out.WriteLine($"║           LAN VAULT DROP · {kindTitle,-31} ║");
        _out.WriteLine("╚════════════════════════════════════════════════════════════╝");
        _out.WriteLine($"  Open on phone : {server.ShareUrl}");
        _out.WriteLine($"  Vault PIN     : {pin}");
        _out.WriteLine($"  Storage       : Encrypted with AES-256-GCM");
        _out.WriteLine($"  Transport     : Local HTTP without TLS (trusted LAN only)");
        _out.WriteLine($"  Payload       : {meta.FileName} ({WebUiTemplates.FormatBytes(meta.OriginalSizeBytes)})");
        _out.WriteLine($"  SHA-256       : {meta.Sha256Hex}");
        _out.WriteLine($"  Policy        : {policy}");
        _out.WriteLine($"  Expires at    : {meta.ExpiresAtUtc.ToLocalTime():HH:mm:ss} local time");
        _out.WriteLine();
        _out.WriteLine(QrEncoder.Encode(server.ShareUrl).RenderTerminal(quietZone: 2));
        _out.WriteLine();
        _out.WriteLine("Scan the QR code from your phone on the same Wi-Fi. Press Ctrl+C to stop.");

        try
        {
            while (!sessionCts.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), sessionCts.Token);
                if (store.PurgeExpired() > 0)
                {
                    _out.WriteLine("[EXPIRED]  TTL elapsed. Encrypted envelope scrubbed from memory.");
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Auto-exit after burn-after-read completion
        }

        return 0;
    }

    private static async Task WaitForCancellationAsync(CancellationToken ct)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using CancellationTokenRegistration reg = ct.Register(() => tcs.TrySetResult());
        await tcs.Task;
    }

    private void PrintUsage()
    {
        _out.WriteLine($"LAN Vault Drop v{Version} — Encrypted Local Wi-Fi File & Note Drop (AES-256-GCM)");
        _out.WriteLine();
        _out.WriteLine("Usage:");
        _out.WriteLine("  lan-vault-drop send <file-path> [options]     Encrypt and serve a file over local Wi-Fi");
        _out.WriteLine("  lan-vault-drop note \"<text>\" [options]        Encrypt and serve a clipboard note over local Wi-Fi");
        _out.WriteLine("  lan-vault-drop receive [options]              Accept PIN-authenticated files/notes from phone to PC");
        _out.WriteLine("  lan-vault-drop encrypt <in> <out> --pin <p>   Encrypt a file offline into a .lvdrop envelope");
        _out.WriteLine("  lan-vault-drop decrypt <in> <out> --pin <p>   Decrypt and authenticate a .lvdrop envelope offline");
        _out.WriteLine("  lan-vault-drop inspect <file.lvdrop>          Inspect header metadata of a .lvdrop envelope");
        _out.WriteLine("  lan-vault-drop qr \"<text>\" [--svg <out.svg>]  Render an ISO 18004 QR code in terminal (and optional SVG)");
        _out.WriteLine();
        _out.WriteLine("Common Options:");
        _out.WriteLine("  --pin <value>            Custom PIN (auto-generates random 6-digit PIN if omitted)");
        _out.WriteLine("  --port <number>          TCP port to listen on (default: 8765, use 0 for ephemeral)");
        _out.WriteLine("  --bind <ip>              Bind address (default: 0.0.0.0)");
        _out.WriteLine("  --max-downloads <n>      Max downloads before burn-after-read (default: 1, 0 = unlimited)");
        _out.WriteLine("  --ttl <minutes>          Time-to-live in minutes (default: 15)");
        _out.WriteLine("  --out <dir>              Destination folder for 'receive' mode (default: ./downloads)");
        _out.WriteLine("  --encrypt-saved          Store files received in 'receive' mode as AES-256-GCM .lvdrop envelopes");
        _out.WriteLine("  --no-auto-exit           Keep server running after a burn-after-read drop is consumed");
        _out.WriteLine("  -h, --help               Show this help text");
        _out.WriteLine("  -v, --version            Show version");
    }

    private int Fail(string message)
    {
        _err.WriteLine($"Error: {message}");
        return 1;
    }

    private static bool IsHelpFlag(string arg) =>
        arg is "-h" or "--help" or "help" or "/?";

    private static IPAddress ParseBindAddress(string raw)
    {
        if (string.Equals(raw, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return IPAddress.Loopback;
        }

        if (!IPAddress.TryParse(raw, out IPAddress? parsed))
        {
            throw new ArgumentException($"Invalid bind IP address: '{raw}'.");
        }

        return parsed;
    }

    private static ParsedOptions ParseOptions(string[] args)
    {
        var positionals = new List<string>();
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var flags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg.StartsWith("--", StringComparison.Ordinal) && arg.Length > 2)
            {
                string key = arg[2..];
                int eq = key.IndexOf('=');
                if (eq > 0)
                {
                    values[key[..eq]] = key[(eq + 1)..];
                    continue;
                }

                if (key is "no-auto-exit" or "encrypt-saved" or "no-invert" or "invert")
                {
                    flags.Add(key);
                    continue;
                }

                if (i + 1 >= args.Length)
                {
                    throw new ArgumentException($"Option '--{key}' requires a value.");
                }

                values[key] = args[++i];
            }
            else
            {
                positionals.Add(arg);
            }
        }

        return new ParsedOptions(positionals, values, flags);
    }

    private sealed class ParsedOptions(
        List<string> positionals,
        Dictionary<string, string> values,
        HashSet<string> flags)
    {
        public List<string> Positionals { get; } = positionals;

        public string? GetString(string name) =>
            values.TryGetValue(name, out string? v) ? v : null;

        public bool HasFlag(string name) => flags.Contains(name);

        public int GetInt(string name, int defaultValue, int min, int max)
        {
            if (!values.TryGetValue(name, out string? raw))
            {
                return defaultValue;
            }

            if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                throw new ArgumentException($"Option '--{name}' must be an integer (got '{raw}').");
            }

            if (parsed < min || parsed > max)
            {
                throw new ArgumentException($"Option '--{name}' must be between {min} and {max} (got {parsed}).");
            }

            return parsed;
        }
    }
}
