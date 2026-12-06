using System.Security.Cryptography;
using LanVaultDrop.Cli;

namespace LanVaultDrop.Tests;

internal static class CliRunnerTests
{
    public static void Register(TestRunner runner)
    {
        const string suite = nameof(CliRunnerTests);

        runner.AddAsync(suite, nameof(Cli_HelpAndVersion_ReturnZero), Cli_HelpAndVersion_ReturnZero);
        runner.AddAsync(suite, nameof(Cli_EncryptInspectDecryptRoundtrip_MatchesOriginal), Cli_EncryptInspectDecryptRoundtrip_MatchesOriginal);
        runner.AddAsync(suite, nameof(Cli_QrCommand_RendersTerminalAndExportsSvg), Cli_QrCommand_RendersTerminalAndExportsSvg);
    }

    private static async Task Cli_HelpAndVersion_ReturnZero()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var cli = new CliRunner(stdout, stderr);

        int helpCode = await cli.RunAsync(["--help"]);
        Assert.Equal(0, helpCode);
        Assert.Contains("LAN Vault Drop", stdout.ToString());
        Assert.Contains("encrypt <in> <out> --pin <p>", stdout.ToString());

        int verCode = await cli.RunAsync(["--version"]);
        Assert.Equal(0, verCode);
        Assert.Contains("lan-vault-drop 1.0.0", stdout.ToString());

        int badCode = await cli.RunAsync(["unknown-cmd"]);
        Assert.Equal(1, badCode);
        Assert.Contains("Unknown command", stderr.ToString());
    }

    private static async Task Cli_EncryptInspectDecryptRoundtrip_MatchesOriginal()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lvd-cli-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            string src = Path.Combine(tempDir, "payload.bin");
            string enc = Path.Combine(tempDir, "payload.lvdrop");
            string dec = Path.Combine(tempDir, "restored.bin");

            byte[] original = RandomNumberGenerator.GetBytes(12_345);
            await File.WriteAllBytesAsync(src, original);

            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            var cli = new CliRunner(stdout, stderr);

            Assert.Equal(0, await cli.RunAsync(["encrypt", src, enc, "--pin", "202699"]));
            Assert.Equal(0, await cli.RunAsync(["inspect", enc]));
            Assert.Contains("Magic      : LVD1", stdout.ToString());
            Assert.Equal(0, await cli.RunAsync(["decrypt", enc, dec, "--pin", "202699"]));

            byte[] restored = await File.ReadAllBytesAsync(dec);
            Assert.BytesEqual(original, restored);

            // Wrong PIN returns non-zero exit code
            string badOut = Path.Combine(tempDir, "wrong.bin");
            Assert.Equal(1, await cli.RunAsync(["decrypt", enc, badOut, "--pin", "000000"]));
            Assert.Contains("GCM tag mismatch", stderr.ToString());
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static async Task Cli_QrCommand_RendersTerminalAndExportsSvg()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lvd-qr-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            string svgPath = Path.Combine(tempDir, "code.svg");
            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            var cli = new CliRunner(stdout, stderr);

            int code = await cli.RunAsync(["qr", "http://192.168.1.25:8765/d/test123", "--svg", svgPath]);
            Assert.Equal(0, code);
            Assert.Contains("QR Version", stdout.ToString());
            Assert.True(File.Exists(svgPath), "SVG output file should be created.");
            Assert.Contains("<svg", await File.ReadAllTextAsync(svgPath));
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
