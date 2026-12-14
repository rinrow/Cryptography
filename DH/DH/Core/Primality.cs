using System.Numerics;
using System.Security.Cryptography;

namespace DH.Core;

/// <summary>
/// Проверка простоты методом Миллера–Рабина и генерация случайных BigInteger.
/// </summary>
public static class Primality
{
    private static readonly int[] SmallPrimes =
    {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37
    };

    // Детерминированный набор оснований для всех n < 2^64.
    private static readonly BigInteger[] DeterministicBases64 =
    {
        2, 325, 9375, 28178, 450775, 9780504, 1795265022
    };

    private static readonly BigInteger[] FixedBases =
    {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37
    };

    public static bool IsPrime(BigInteger n)
    {
        if (n < 2)
        {
            return false;
        }

        foreach (int prime in SmallPrimes)
        {
            if (n == prime)
            {
                return true;
            }

            if (n % prime == 0)
            {
                return false;
            }
        }

        if (n < 41 * 41)
        {
            return true;
        }

        BigInteger d = n - BigInteger.One;
        int s = 0;
        while (d.IsEven)
        {
            d /= 2;
            s++;
        }

        if (n <= ulong.MaxValue)
        {
            foreach (BigInteger baseValue in DeterministicBases64)
            {
                if (!IsStrongProbablePrime(n, d, s, baseValue))
                {
                    return false;
                }
            }

            return true;
        }

        foreach (BigInteger baseValue in FixedBases)
        {
            if (!IsStrongProbablePrime(n, d, s, baseValue))
            {
                return false;
            }
        }

        // Для чисел больше 2^64 добавляем случайные основания.
        for (int round = 0; round < 16; round++)
        {
            BigInteger baseValue = RandomBelow(n - 3) + 2;
            if (!IsStrongProbablePrime(n, d, s, baseValue))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsStrongProbablePrime(BigInteger n, BigInteger d, int s, BigInteger baseValue)
    {
        BigInteger a = baseValue % n;
        if (a == BigInteger.Zero)
        {
            return true;
        }

        BigInteger x = BigInteger.ModPow(a, d, n);
        if (x == BigInteger.One || x == n - BigInteger.One)
        {
            return true;
        }

        for (int r = 1; r < s; r++)
        {
            x = x * x % n;
            if (x == n - BigInteger.One)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Равномерное случайное число в полуинтервале [0, exclusiveUpperBound).
    /// </summary>
    public static BigInteger RandomBelow(BigInteger exclusiveUpperBound)
    {
        if (exclusiveUpperBound <= BigInteger.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(exclusiveUpperBound),
                "Верхняя граница должна быть положительной.");
        }

        int byteCount = exclusiveUpperBound.GetByteCount(isUnsigned: true);
        byte[] bytes = new byte[byteCount];

        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            BigInteger value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
            if (value < exclusiveUpperBound)
            {
                return value;
            }
        }
    }
}
