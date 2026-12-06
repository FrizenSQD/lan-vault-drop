using System.Diagnostics;

namespace LanVaultDrop.Tests;

internal sealed class AssertionFailedException(string message) : Exception(message);

/// <summary>
/// Deterministic TimeProvider for unit-testing TTL expiration and brute-force lockouts without delays.
/// </summary>
internal sealed class ManualTimeProvider(DateTimeOffset startUtc) : TimeProvider
{
    private DateTimeOffset _utcNow = startUtc;

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
}

internal static class Assert
{
    public static void True(bool condition, string? message = null)
    {
        if (!condition)
        {
            throw new AssertionFailedException(message ?? "Expected condition to be true, but was false.");
        }
    }

    public static void False(bool condition, string? message = null)
    {
        if (condition)
        {
            throw new AssertionFailedException(message ?? "Expected condition to be false, but was true.");
        }
    }

    public static void Equal<T>(T expected, T actual, string? message = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new AssertionFailedException(
                message ?? $"Expected '{expected}', but got '{actual}'.");
        }
    }

    public static void NotEqual<T>(T notExpected, T actual, string? message = null)
    {
        if (EqualityComparer<T>.Default.Equals(notExpected, actual))
        {
            throw new AssertionFailedException(
                message ?? $"Did not expect value '{actual}'.");
        }
    }

    public static void BytesEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string? message = null)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new AssertionFailedException(
                message ?? $"Byte sequences differ (expected {expected.Length} bytes, got {actual.Length} bytes).");
        }
    }

    public static void Contains(string expectedSubstring, string actual, string? message = null)
    {
        if (!actual.Contains(expectedSubstring, StringComparison.Ordinal))
        {
            throw new AssertionFailedException(
                message ?? $"Expected string to contain '{expectedSubstring}'.");
        }
    }

    public static void DoesNotContain(string unexpectedSubstring, string actual, string? message = null)
    {
        if (actual.Contains(unexpectedSubstring, StringComparison.Ordinal))
        {
            throw new AssertionFailedException(
                message ?? $"Did not expect string to contain '{unexpectedSubstring}'.");
        }
    }

    public static TException Throws<TException>(Action action, string? message = null)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new AssertionFailedException(
                message ?? $"Expected {typeof(TException).Name}, but caught {ex.GetType().Name}: {ex.Message}");
        }

        throw new AssertionFailedException(
            message ?? $"Expected {typeof(TException).Name}, but no exception was thrown.");
    }
}

internal sealed class TestRunner
{
    private readonly List<(string Suite, string Name, Func<Task> Test)> _tests = [];

    public void Add(string suite, string name, Action test) =>
        _tests.Add((suite, name, () => { test(); return Task.CompletedTask; }));

    public void AddAsync(string suite, string name, Func<Task> test) =>
        _tests.Add((suite, name, test));

    public async Task<int> RunAllAsync()
    {
        int passed = 0;
        int failed = 0;
        var totalSw = Stopwatch.StartNew();

        Console.WriteLine($"Running {_tests.Count} test(s) for LAN Vault Drop (.NET 11)...");
        Console.WriteLine(new string('-', 72));

        foreach ((string suite, string name, Func<Task> test) in _tests)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                await test();
                sw.Stop();
                passed++;
                Console.WriteLine($"  [PASS] {suite}.{name} ({sw.ElapsedMilliseconds} ms)");
            }
            catch (Exception ex)
            {
                sw.Stop();
                failed++;
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"  [FAIL] {suite}.{name} ({sw.ElapsedMilliseconds} ms)");
                Console.WriteLine($"         {ex.GetType().Name}: {ex.Message}");
                Console.ResetColor();
            }
        }

        totalSw.Stop();
        Console.WriteLine(new string('-', 72));
        Console.WriteLine($"Summary: {passed} passed, {failed} failed, {_tests.Count} total ({totalSw.ElapsedMilliseconds} ms)");

        return failed == 0 ? 0 : 1;
    }
}
