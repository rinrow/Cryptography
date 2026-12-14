using System.Numerics;
using DH.Core;
using DH.DiffieHellman;

namespace DH.Demo;

public static class DiffieHellmanDemo
{
    public static void Run(int bitLength = 128)
    {
        Console.WriteLine($"Генерация безопасного простого p ({bitLength} бит)...");
        DiffieHellmanParameters parameters = DiffieHellmanParameters.Generate(bitLength);

        BigInteger q = (parameters.P - BigInteger.One) / 2;

        Console.WriteLine($"p = {parameters.P}");
        Console.WriteLine($"q = {q}");
        Console.WriteLine($"g = {parameters.G}");
        Console.WriteLine($"p простое: {Primality.IsPrime(parameters.P)}");
        Console.WriteLine($"q простое: {Primality.IsPrime(q)}");
        Console.WriteLine();

        var alice = new DiffieHellmanParty("Алиса", parameters.P, parameters.G);
        var bob = new DiffieHellmanParty("Боб", parameters.P, parameters.G);

        Console.WriteLine($"Приватный ключ Алисы: {alice.PrivateKey}");
        Console.WriteLine($"Открытый ключ Алисы: {alice.PublicKey}");
        Console.WriteLine($"Приватный ключ Боба:  {bob.PrivateKey}");
        Console.WriteLine($"Открытый ключ Боба:  {bob.PublicKey}");
        Console.WriteLine();

        BigInteger aliceSecret = alice.ComputeSharedSecret(bob.PublicKey);
        BigInteger bobSecret = bob.ComputeSharedSecret(alice.PublicKey);

        Console.WriteLine($"Общий секрет Алисы: {aliceSecret}");
        Console.WriteLine($"Общий секрет Боба:  {bobSecret}");
        Console.WriteLine(aliceSecret == bobSecret
            ? "Секреты совпадают."
            : "ОШИБКА: секреты не совпадают!");
    }
}
