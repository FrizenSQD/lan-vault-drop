using System.Text;

namespace LanVaultDrop.Tests;

public static class Program
{
    public static async Task<int> Main()
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // Ignore in redirected hosts
        }

        var runner = new TestRunner();
        VaultCipherTests.Register(runner);
        QrEncoderTests.Register(runner);
        DropStoreTests.Register(runner);
        HttpServerIntegrationTests.Register(runner);
        CliRunnerTests.Register(runner);

        return await runner.RunAllAsync();
    }
}
