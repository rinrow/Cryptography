using System.Numerics;
using DH.Demo;

if (args.Length == 0)
{
    DiffieHellmanDemo.Run();
    //PrimitiveRootsDemo.Run();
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
            if (!BigInteger.TryParse(args[1], out BigInteger parsed) || parsed < 2)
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

        if (args.Length > 1 && (!int.TryParse(args[1], out bitLength) || bitLength < 5))
        {
            Console.WriteLine("Использование: dh [bitLength], где bitLength >= 5.");
            return;
        }

        DiffieHellmanDemo.Run(bitLength);
        break;
    }

    case "all":
        PrimitiveRootsDemo.Run();
        DiffieHellmanDemo.Run();
        break;

    default:
        PrintUsage();
        break;
}

static void PrintUsage()
{
    Console.WriteLine("Использование:");
    Console.WriteLine("  dotnet run --project DH/DH                 — ввести n и найти первообразные корни в Z_n");
    Console.WriteLine("  dotnet run --project DH/DH -- roots [n]    — то же, но n можно передать аргументом");
    Console.WriteLine("  dotnet run --project DH/DH -- dh [bits]    — демонстрация протокола Диффи–Хеллмана");
    Console.WriteLine("  dotnet run --project DH/DH -- all          — оба демонстрационных сценария");
}
