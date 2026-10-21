using System.Numerics;

namespace RSA_tests.Helpers;

/// <summary>
/// Независимые эталонные реализации — НЕ переиспользуют код из RSA_lab.
/// </summary>
internal static class ReferenceImplementations
{
    /// <summary>
    /// Лежандр по определению: перебор x = 0..p-1, ищем x^2 ≡ a (mod p).
    /// Работает только для небольших p. Используется как эталон в тестах.
    /// </summary>
    public static int LegendreByDefinition(BigInteger a, BigInteger p)
    {
        if (p <= 2 || p.IsEven)
            throw new ArgumentException("p должно быть нечётным простым > 2.", nameof(p));

        a = Mod(a, p);
        if (a.IsZero)
            return 0;

        for (BigInteger x = 1; x < p; x++)
        {
            if (Mod(x * x, p) == a)
                return 1;
        }
        return -1;
    }

    /// <summary>
    /// Якоби через независимую рекурсивную реализацию (не совпадает с итеративной в сервисе).
    /// </summary>
    public static int JacobiRecursive(BigInteger a, BigInteger n)
    {
        if (n <= 0 || n.IsEven)
            throw new ArgumentException("n должно быть нечётным положительным.", nameof(n));

        a = Mod(a, n);

        if (a.IsZero)
            return n.IsOne ? 1 : 0;

        if (a.IsOne)
            return 1;

        // (2/n) = (-1)^((n^2-1)/8)
        if (a == 2)
        {
            BigInteger nMod8 = Mod(n, 8);
            return (nMod8 == 1 || nMod8 == 7) ? 1 : -1;
        }

        // Разложение a = 2^t * a'
        int twos = 0;
        BigInteger aPrime = a;
        while (aPrime.IsEven)
        {
            aPrime >>= 1;
            twos++;
        }

        // (2/n)^twos
        int sign2 = 1;
        if ((twos & 1) == 1)
        {
            BigInteger nMod8 = Mod(n, 8);
            sign2 = (nMod8 == 1 || nMod8 == 7) ? 1 : -1;
        }

        // Закон взаимности: (a'/n) = (n/a') * (-1)^(((a'-1)/2)*((n-1)/2))
        int signReciprocity = 1;
        if (Mod(aPrime, 4) == 3 && Mod(n, 4) == 3)
            signReciprocity = -1;

        int rest = JacobiRecursive(n, aPrime);
        return sign2 * signReciprocity * rest;
    }

    private static BigInteger Mod(BigInteger a, BigInteger m)
    {
        BigInteger r = a % m;
        return r.Sign < 0 ? r + m : r;
    }

    // Небольшой список простых чисел (для параметризованных тестов)
    public static readonly int[] SmallPrimes =
    {
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
        53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101
    };
}