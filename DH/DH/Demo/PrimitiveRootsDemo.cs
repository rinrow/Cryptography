using System.Numerics;
using DH.Core;
using DH.PrimitiveRoots;

namespace DH.Demo;

public static class PrimitiveRootsDemo
{
    public static void Run(BigInteger? n = null)
    {
        BigInteger modulus;

        if (n.HasValue)
        {
            modulus = n.Value;
        }
        else
        {
            Console.Write("Введите n (n >= 2): ");
            string? input = Console.ReadLine();
            if (!BigInteger.TryParse(input, out modulus))
            {
                Console.WriteLine("Некорректное число.");
                return;
            }
        }

        if (modulus < 2)
        {
            Console.WriteLine("n должно быть не меньше 2.");
            return;
        }

        if (!PrimitiveRootsOfUnity.HasPrimitiveRootsOfUnity(modulus))
        {
            Console.WriteLine($"В Z_{modulus} первообразных корней из 1 не существует.");
            return;
        }

        List<BigInteger> roots = PrimitiveRootsOfUnity
            .FindPrimitiveRootsOfUnity(modulus)
            .ToList();

        BigInteger phi = IntegerMath.EulerPhi(modulus);

        Console.WriteLine($"n = {modulus}");
        Console.WriteLine($"phi(n) = {phi}");
        Console.WriteLine($"Количество первообразных корней = {roots.Count} (phi(phi(n)) = {IntegerMath.EulerPhi(phi)})");
        Console.WriteLine("Первообразные корни из 1:");
        Console.WriteLine(string.Join(", ", roots));
    }
}
