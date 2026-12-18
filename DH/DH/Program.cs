using System.Globalization;
using System.Numerics;
using System.Text;
using DH.Demo;

try
{
    Console.OutputEncoding = Encoding.UTF8;
}
catch (IOException)
{
    // Если консоль не позволяет сменить кодировку, используется системная.
}

if (args.Length == 0)
{
    PrimitiveRootsDemo.Run();
    return;
}

string command = args[0].Trim().ToLowerInvariant();

switch (command)
{
    case "roots":
    {
        BigInteger? n = null;

        if (args.Length > 1)
        {
            if (!BigInteger.TryParse(args[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out BigInteger parsed)
                || parsed < 2)
            {
                Console.WriteLine("Использование: roots [n], где n >= 2.");
                return;
            }

            n = parsed;
        }

        PrimitiveRootsDemo.Run(n);
        break;
    }

    case "dh":
    {
        int bitLength = 128;

        if (args.Length > 1
            && (!int.TryParse(args[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out bitLength)
                || bitLength < 5))
        {
            Console.WriteLine("Использование: dh [bitLength], где bitLength >= 5.");
            return;
        }

        await DiffieHellmanDemo.RunAsync(bitLength);
        break;
    }

    // Внутренние команды: их запускает демонстрация dh в отдельных процессах.
    case "alice":
    {
        if (args.Length < 2)
        {
            Console.WriteLine("Внутренняя команда: alice <pipeName> [bitLength]");
            return;
        }

        int bitLength = 128;
        if (args.Length > 2
            && (!int.TryParse(args[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out bitLength)
                || bitLength < 5))
        {
            Console.WriteLine("Некорректная длина ключа.");
            return;
        }

        DiffieHellmanDemo.RunAlice(args[1], bitLength);
        break;
    }

    case "bob":
    {
        if (args.Length < 2)
        {
            Console.WriteLine("Внутренняя команда: bob <pipeName>");
            return;
        }

        DiffieHellmanDemo.RunBob(args[1]);
        break;
    }

    case "all":
        PrimitiveRootsDemo.Run();
        await DiffieHellmanDemo.RunAsync();
        break;

    default:
        PrintUsage();
        break;
}

static void PrintUsage()
{
    Console.WriteLine("Использование:");
    Console.WriteLine("  dotnet run --project DH/DH.csproj              — ввести n и найти первообразные корни в Z_n");
    Console.WriteLine("  dotnet run --project DH/DH.csproj -- roots [n] — то же, но n можно передать аргументом");
    Console.WriteLine("  dotnet run --project DH/DH.csproj -- dh [bits] — запустить два процесса Алисы и Боба через канал");
    Console.WriteLine("  dotnet run --project DH/DH.csproj -- all       — оба демонстрационных сценария");
}
