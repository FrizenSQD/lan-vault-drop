using System.Text;
using LanVaultDrop.Cli;

namespace LanVaultDrop;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // Ignore when stdout is redirected in non-interactive hosts
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var runner = new CliRunner(Console.Out, Console.Error);
        return await runner.RunAsync(args, cts.Token);
    }
}
