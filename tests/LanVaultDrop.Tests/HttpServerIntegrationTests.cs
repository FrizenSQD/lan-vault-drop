using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanVaultDrop.Core;
using LanVaultDrop.Crypto;
using LanVaultDrop.Server;

namespace LanVaultDrop.Tests;

internal static class HttpServerIntegrationTests
{
    public static void Register(TestRunner runner)
    {
        const string suite = nameof(HttpServerIntegrationTests);

        runner.AddAsync(suite, nameof(HealthAndQrEndpoints_ReturnExpectedPayloadAndSecurityHeaders), HealthAndQrEndpoints_ReturnExpectedPayloadAndSecurityHeaders);
        runner.AddAsync(suite, nameof(DropWebUiAndMeta_RenderQrWithoutLeakingSecret), DropWebUiAndMeta_RenderQrWithoutLeakingSecret);
        runner.AddAsync(suite, nameof(FileDrop_HttpUnlock_RoundtripAndBurnAfterRead), FileDrop_HttpUnlock_RoundtripAndBurnAfterRead);
        runner.AddAsync(suite, nameof(NoteDrop_HttpUnlock_ReturnsDecryptedJsonAndBurns), NoteDrop_HttpUnlock_ReturnsDecryptedJsonAndBurns);
        runner.AddAsync(suite, nameof(HttpBruteForcePin_Triggers429WithRetryAfter), HttpBruteForcePin_Triggers429WithRetryAfter);
        runner.AddAsync(suite, nameof(ReceiveMode_UploadFileNoteAndEncryptedAtRest_WorksEndToEnd), ReceiveMode_UploadFileNoteAndEncryptedAtRest_WorksEndToEnd);
    }

    private static async Task HealthAndQrEndpoints_ReturnExpectedPayloadAndSecurityHeaders()
    {
        var store = new DropStore();
        DropMetadata drop = store.CreateNoteDrop("hello-lan", "123456", TimeSpan.FromMinutes(10));

        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                PrimaryDropId = drop.Id,
            });
        await server.StartAsync();

        Assert.True(server.BoundPort > 0, "Ephemeral port must be assigned.");

        using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

        using HttpResponseMessage healthRes = await http.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, healthRes.StatusCode);
        Assert.Equal("nosniff", healthRes.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", healthRes.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", healthRes.Headers.GetValues("Referrer-Policy").Single());

        string healthJson = await healthRes.Content.ReadAsStringAsync();
        Assert.Contains("\"status\":\"ok\"", healthJson);
        Assert.Contains("\"mode\":\"send\"", healthJson);

        using HttpResponseMessage qrRes = await http.GetAsync("/api/qr?text=http://127.0.0.1:8765/test");
        Assert.Equal(HttpStatusCode.OK, qrRes.StatusCode);
        Assert.Equal("image/svg+xml", qrRes.Content.Headers.ContentType!.MediaType);
        string svg = await qrRes.Content.ReadAsStringAsync();
        Assert.Contains("<svg", svg);
        Assert.Contains("</svg>", svg);
    }

    private static async Task DropWebUiAndMeta_RenderQrWithoutLeakingSecret()
    {
        const string secretText = "SUPER-SECRET-TOKEN-994422-NEVER-IN-HTML";
        var store = new DropStore();
        DropMetadata drop = store.CreateNoteDrop(secretText, "314159", TimeSpan.FromMinutes(10));

        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                PrimaryDropId = drop.Id,
            });
        await server.StartAsync();

        using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

        string html = await http.GetStringAsync($"/d/{drop.Id}");
        Assert.Contains("LAN Vault Drop", html);
        Assert.Contains("<svg", html);
        Assert.DoesNotContain(secretText, html, "Plaintext secret must never appear in unauthenticated HTML.");

        string metaJson = await http.GetStringAsync($"/api/drops/{drop.Id}/meta");
        Assert.Contains(drop.Id, metaJson);
        Assert.Contains("\"status\":\"active\"", metaJson);
        Assert.DoesNotContain(secretText, metaJson);
    }

    private static async Task FileDrop_HttpUnlock_RoundtripAndBurnAfterRead()
    {
        byte[] originalFile = RandomNumberGenerator.GetBytes(24 * 1024 + 19);
        string expectedSha = VaultCipher.ComputeSha256Hex(originalFile);

        var store = new DropStore();
        DropMetadata drop = store.CreateFileDrop("archive.bin", originalFile, "482910", TimeSpan.FromMinutes(10), maxDownloads: 1);

        string? unlockedBy = null;
        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                PrimaryDropId = drop.Id,
                OnDropUnlocked = (_, client) => unlockedBy = client,
            });
        await server.StartAsync();

        using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

        // 1. Wrong PIN -> 401 Unauthorized
        using HttpResponseMessage wrongRes = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "000000" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrongRes.StatusCode);

        // 2. Correct PIN -> 200 OK + exact binary bytes + headers
        using HttpResponseMessage okRes = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "482910" });
        Assert.Equal(HttpStatusCode.OK, okRes.StatusCode);
        Assert.Equal(expectedSha, okRes.Headers.GetValues("X-Content-SHA256").Single());
        Assert.Equal("true", okRes.Headers.GetValues("X-Drop-Burned").Single());
        Assert.Equal("0", okRes.Headers.GetValues("X-Remaining-Downloads").Single());

        byte[] downloaded = await okRes.Content.ReadAsByteArrayAsync();
        Assert.BytesEqual(originalFile, downloaded);
        Assert.True(!string.IsNullOrEmpty(unlockedBy), "OnDropUnlocked callback should be invoked.");

        // 3. Burned drop -> 410 Gone
        using HttpResponseMessage burnedRes = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "482910" });
        Assert.Equal(HttpStatusCode.Gone, burnedRes.StatusCode);
    }

    private static async Task NoteDrop_HttpUnlock_ReturnsDecryptedJsonAndBurns()
    {
        const string secretNote = "API_KEY=lv_live_8392019\nRegion=eu-central-1";
        var store = new DropStore();
        DropMetadata drop = store.CreateNoteDrop(secretNote, "607080", TimeSpan.FromMinutes(10), maxDownloads: 1);

        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                PrimaryDropId = drop.Id,
            });
        await server.StartAsync();

        using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

        using HttpResponseMessage okRes = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "607080" });
        Assert.Equal(HttpStatusCode.OK, okRes.StatusCode);

        using JsonDocument doc = JsonDocument.Parse(await okRes.Content.ReadAsStringAsync());
        Assert.Equal(secretNote, doc.RootElement.GetProperty("note").GetString());
        Assert.True(doc.RootElement.GetProperty("burned").GetBoolean());
        Assert.Equal(drop.Sha256Hex, doc.RootElement.GetProperty("sha256").GetString());

        using HttpResponseMessage secondRes = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "607080" });
        Assert.Equal(HttpStatusCode.Gone, secondRes.StatusCode);
    }

    private static async Task HttpBruteForcePin_Triggers429WithRetryAfter()
    {
        var store = new DropStore(new DropStoreOptions(MaxPinAttempts: 2, LockoutDuration: TimeSpan.FromSeconds(30)));
        DropMetadata drop = store.CreateNoteDrop("locked-note", "889900", TimeSpan.FromMinutes(10));

        await using var server = new DropHttpServer(
            store,
            new DropServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                PrimaryDropId = drop.Id,
            });
        await server.StartAsync();

        using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

        using HttpResponseMessage fail1 = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "111111" });
        Assert.Equal(HttpStatusCode.Unauthorized, fail1.StatusCode);

        using HttpResponseMessage fail2 = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "222222" });
        Assert.Equal(HttpStatusCode.TooManyRequests, fail2.StatusCode);
        Assert.True(fail2.Headers.Contains("Retry-After"), "429 response must include Retry-After header.");

        // Correct PIN is also rejected during active lockout
        using HttpResponseMessage locked = await PostJsonAsync(http, $"/api/drops/{drop.Id}/unlock", new { pin = "889900" });
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
    }

    private static async Task ReceiveMode_UploadFileNoteAndEncryptedAtRest_WorksEndToEnd()
    {
        string tempOut = Path.Combine(Path.GetTempPath(), $"lvd-receive-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempOut);

        try
        {
            var received = new List<ReceivedUploadRecord>();
            var store = new DropStore();

            await using var server = new DropHttpServer(
                store,
                new DropServerOptions
                {
                    BindAddress = IPAddress.Loopback,
                    Port = 0,
                    EnableReceive = true,
                    ReceivePin = "554433",
                    ReceiveOutputDirectory = tempOut,
                    EncryptReceivedFilesAtRest = true,
                    OnUploadReceived = (rec, _) => received.Add(rec),
                });
            await server.StartAsync();

            using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

            // Receive HTML page renders cleanly
            string html = await http.GetStringAsync("/receive");
            Assert.Contains("Send to PC", html);
            Assert.Contains("<svg", html);

            // 1. Wrong PIN -> 401
            using (var badForm = new MultipartFormDataContent())
            {
                badForm.Add(new StringContent("000000"), "pin");
                badForm.Add(new StringContent("blocked"), "note");
                using HttpResponseMessage badRes = await http.PostAsync("/api/receive/upload", badForm);
                Assert.Equal(HttpStatusCode.Unauthorized, badRes.StatusCode);
            }

            // 2. Upload file with traversal attempt filename -> sanitized & saved as encrypted .lvdrop
            byte[] fileBytes = Encoding.UTF8.GetBytes("Binary photo payload from mobile device 12345");
            using (var fileForm = new MultipartFormDataContent())
            {
                fileForm.Add(new StringContent("554433"), "pin");
                var byteContent = new ByteArrayContent(fileBytes);
                byteContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                fileForm.Add(byteContent, "file", "../../escape/photo.jpg");

                using HttpResponseMessage okRes = await http.PostAsync("/api/receive/upload", fileForm);
                Assert.Equal(HttpStatusCode.Created, okRes.StatusCode);

                using JsonDocument doc = JsonDocument.Parse(await okRes.Content.ReadAsStringAsync());
                string savedName = doc.RootElement.GetProperty("savedFileName").GetString()!;
                Assert.Equal("photo.jpg.lvdrop", savedName);
                Assert.True(doc.RootElement.GetProperty("encryptedAtRest").GetBoolean());

                string fullSavedPath = Path.Combine(tempOut, savedName);
                Assert.True(File.Exists(fullSavedPath), "Uploaded .lvdrop file must exist in target folder.");

                byte[] decrypted = VaultCipher.DecryptBytes(File.ReadAllBytes(fullSavedPath), "554433");
                Assert.BytesEqual(fileBytes, decrypted);
            }

            // 3. Upload clipboard note -> saved encrypted and decryptable with same PIN
            using (var noteForm = new MultipartFormDataContent())
            {
                noteForm.Add(new StringContent("554433"), "pin");
                noteForm.Add(new StringContent("Meeting link: https://example.local/room-42"), "note");

                using HttpResponseMessage noteRes = await http.PostAsync("/api/receive/upload", noteForm);
                Assert.Equal(HttpStatusCode.Created, noteRes.StatusCode);
            }

            Assert.Equal(2, received.Count);
            Assert.False(received[0].IsNote);
            Assert.True(received[1].IsNote);
            string decryptedNote = VaultCipher.DecryptText(File.ReadAllBytes(received[1].FullPath), "554433");
            Assert.Equal("Meeting link: https://example.local/room-42", decryptedNote);
        }
        finally
        {
            if (Directory.Exists(tempOut))
            {
                Directory.Delete(tempOut, recursive: true);
            }
        }
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient http, string path, object payload)
    {
        string json = JsonSerializer.Serialize(payload);
        return http.PostAsync(path, new StringContent(json, Encoding.UTF8, "application/json"));
    }
}
