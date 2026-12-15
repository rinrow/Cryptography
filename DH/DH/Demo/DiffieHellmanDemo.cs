using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Numerics;
using System.Reflection;
using System.Text;
using DH.Core;
using DH.DiffieHellman;

namespace DH.Demo;

/// <summary>
/// Демонстрация протокола Диффи–Хеллмана двумя отдельными процессами.
/// Алиса и Боб обмениваются данными через именованный канал.
/// </summary>
public static class DiffieHellmanDemo
{
    private const string SecretPrefix = "SECRET=";

    private static readonly TimeSpan ChildConnectTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ChildExitTimeout = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Запускает два дочерних процесса (Алиса и Боб) и выводит результат обмена.
    /// </summary>
    public static async Task RunAsync(int bitLength = 128)
    {
        string pipeName = "dh-" + Guid.NewGuid().ToString("N");

        Console.WriteLine("Демонстрация Диффи–Хеллмана двумя процессами.");
        Console.WriteLine($"Именованный канал: {pipeName}");
        Console.WriteLine();

        using Process alice = StartChild("alice", pipeName, bitLength.ToString(CultureInfo.InvariantCulture));
        using Process bob = StartChild("bob", pipeName);

        Task<string> aliceOutput = alice.StandardOutput.ReadToEndAsync();
        Task<string> bobOutput = bob.StandardOutput.ReadToEndAsync();
        Task<string> aliceError = alice.StandardError.ReadToEndAsync();
        Task<string> bobError = bob.StandardError.ReadToEndAsync();

        using var timeout = new CancellationTokenSource(ChildExitTimeout);

        try
        {
            await Task.WhenAll(
                alice.WaitForExitAsync(timeout.Token),
                bob.WaitForExitAsync(timeout.Token));
        }
        catch (OperationCanceledException)
        {
            TryKill(alice);
            TryKill(bob);
            Console.WriteLine("Превышено время ожидания завершения дочерних процессов.");
            return;
        }

        string aliceText = await aliceOutput;
        string bobText = await bobOutput;
        string aliceErrorText = await aliceError;
        string bobErrorText = await bobError;

        PrintChildOutput("Алиса", aliceText, aliceErrorText);
        PrintChildOutput("Боб", bobText, bobErrorText);

        if (alice.ExitCode != 0 || bob.ExitCode != 0)
        {
            Console.WriteLine(
                $"Дочерние процессы завершились с ошибкой: Алиса = {alice.ExitCode}, Боб = {bob.ExitCode}.");
            return;
        }

        BigInteger? aliceSecret = ExtractSecret(aliceText);
        BigInteger? bobSecret = ExtractSecret(bobText);

        if (aliceSecret is null || bobSecret is null)
        {
            Console.WriteLine("Не удалось извлечь общий секрет из вывода дочерних процессов.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine($"Секрет Алисы: {aliceSecret.Value}");
        Console.WriteLine($"Секрет Боба:  {bobSecret.Value}");
        Console.WriteLine(aliceSecret.Value == bobSecret.Value
            ? "Секреты совпадают."
            : "ОШИБКА: секреты не совпадают!");
    }

    /// <summary>
    /// Процесс Алисы: создаёт канал, генерирует p, g и свой ключ,
    /// затем получает ключ Боба и вычисляет общий секрет.
    /// </summary>
    public static void RunAlice(string pipeName, int bitLength)
    {
        ConfigureChildConsole();

        using var server = new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.None);

        Console.WriteLine("Алиса: ожидание подключения Боба...");

        using (var connectTimeout = new CancellationTokenSource(ChildConnectTimeout))
        {
            server.WaitForConnectionAsync(connectTimeout.Token).GetAwaiter().GetResult();
        }

        Console.WriteLine("Алиса: Боб подключён.");

        DiffieHellmanParameters parameters = DiffieHellmanParameters.Generate(bitLength);
        var alice = new DiffieHellmanParty("Алиса", parameters.P, parameters.G);

        using var reader = new StreamReader(server, Encoding.UTF8);
        using var writer = new StreamWriter(server, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            AutoFlush = true
        };

        writer.WriteLine(parameters.P.ToString(CultureInfo.InvariantCulture));
        writer.WriteLine(parameters.G.ToString(CultureInfo.InvariantCulture));
        writer.WriteLine(alice.PublicKey.ToString(CultureInfo.InvariantCulture));

        Console.WriteLine($"Алиса: сгенерировано p = {parameters.P}");
        Console.WriteLine($"Алиса: первообразный корень g = {parameters.G}");
        Console.WriteLine($"Алиса: открытый ключ A = {alice.PublicKey}");

        string? bobPublicLine = reader.ReadLine();
        if (bobPublicLine is null)
        {
            throw new IOException("Канал закрыт до получения открытого ключа Боба.");
        }

        BigInteger bobPublicKey = BigInteger.Parse(bobPublicLine, CultureInfo.InvariantCulture);
        BigInteger sharedSecret = alice.ComputeSharedSecret(bobPublicKey);

        Console.WriteLine($"Алиса: получила открытый ключ B = {bobPublicKey}");
        Console.WriteLine($"Алиса: общий секрет = {sharedSecret}");
        Console.WriteLine($"{SecretPrefix}{sharedSecret.ToString(CultureInfo.InvariantCulture)}");
    }

    /// <summary>
    /// Процесс Боба: подключается к каналу, получает p, g и ключ Алисы,
    /// отправляет свой ключ и вычисляет общий секрет.
    /// </summary>
    public static void RunBob(string pipeName)
    {
        ConfigureChildConsole();

        using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.None);

        Console.WriteLine("Боб: подключение к Алисе...");
        client.Connect((int)ChildConnectTimeout.TotalMilliseconds);
        Console.WriteLine("Боб: подключён.");

        using var reader = new StreamReader(client, Encoding.UTF8);
        using var writer = new StreamWriter(client, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            AutoFlush = true
        };

        string? pLine = reader.ReadLine();
        string? gLine = reader.ReadLine();
        string? alicePublicLine = reader.ReadLine();

        if (pLine is null || gLine is null || alicePublicLine is null)
        {
            throw new IOException("Канал закрыт до получения параметров p, g и открытого ключа Алисы.");
        }

        BigInteger p = BigInteger.Parse(pLine, CultureInfo.InvariantCulture);
        BigInteger g = BigInteger.Parse(gLine, CultureInfo.InvariantCulture);
        BigInteger alicePublicKey = BigInteger.Parse(alicePublicLine, CultureInfo.InvariantCulture);

        var bob = new DiffieHellmanParty("Боб", p, g);
        writer.WriteLine(bob.PublicKey.ToString(CultureInfo.InvariantCulture));

        Console.WriteLine($"Боб: получил p = {p}");
        Console.WriteLine($"Боб: получил g = {g}");
        Console.WriteLine($"Боб: получил открытый ключ A = {alicePublicKey}");
        Console.WriteLine($"Боб: открытый ключ B = {bob.PublicKey}");

        BigInteger sharedSecret = bob.ComputeSharedSecret(alicePublicKey);
        Console.WriteLine($"Боб: общий секрет = {sharedSecret}");
        Console.WriteLine($"{SecretPrefix}{sharedSecret.ToString(CultureInfo.InvariantCulture)}");
    }

    private static void ConfigureChildConsole()
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch (IOException)
        {
            // Если изменить кодировку консоли нельзя, остаётся системная.
        }
    }

    private static Process StartChild(params string[] arguments)
    {
        string? processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
        {
            throw new InvalidOperationException("Не удалось определить путь к текущему процессу.");
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = processPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true
        };

        // При запуске через "dotnet DH.dll" нужно передать сборку явно.
        if (Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            string? assemblyPath = Assembly.GetEntryAssembly()?.Location;
            if (string.IsNullOrWhiteSpace(assemblyPath))
            {
                throw new InvalidOperationException("Не удалось определить путь к сборке.");
            }

            startInfo.ArgumentList.Add(assemblyPath);
        }

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        return Process.Start(startInfo)
            ?? throw new InvalidOperationException("Не удалось запустить дочерний процесс.");
    }

    private static void PrintChildOutput(string name, string standardOutput, string standardError)
    {
        foreach (string line in SplitLines(standardOutput))
        {
            if (!line.StartsWith(SecretPrefix, StringComparison.Ordinal))
            {
                Console.WriteLine($"[{name}] {line}");
            }
        }

        foreach (string line in SplitLines(standardError))
        {
            Console.WriteLine($"[{name}:stderr] {line}");
        }
    }

    private static BigInteger? ExtractSecret(string output)
    {
        foreach (string line in SplitLines(output))
        {
            if (!line.StartsWith(SecretPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            string valueText = line[SecretPrefix.Length..];
            if (BigInteger.TryParse(valueText, NumberStyles.Integer, CultureInfo.InvariantCulture, out BigInteger value))
            {
                return value;
            }
        }

        return null;
    }

    private static IEnumerable<string> SplitLines(string text)
    {
        return text.Split(
            new[] { "\r\n", "\n", "\r" },
            StringSplitOptions.RemoveEmptyEntries);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // Процесс уже завершился.
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Не удалось завершить процесс; ничего дополнительно не делаем.
        }
    }
}
