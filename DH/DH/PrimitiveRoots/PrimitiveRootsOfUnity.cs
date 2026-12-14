using System.Numerics;
using DH.Core;

namespace DH.PrimitiveRoots;

/// <summary>
/// Нахождение первообразных корней из 1 в Z_n.
/// </summary>
public static class PrimitiveRootsOfUnity
{
    /// <summary>
    /// Проверка условия существования первообразных корней из 1 в Z_n:
    /// n = 2, n = 4 или n = 2^j * p^k, где p — нечётное простое,
    /// j принадлежит {0, 1}, k >= 1.
    /// </summary>
    public static bool HasPrimitiveRootsOfUnity(BigInteger n)
    {
        if (n < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "n должно быть не меньше 2.");
        }

        if (n == 2 || n == 4)
        {
            return true;
        }

        IReadOnlyDictionary<BigInteger, int> factors = IntegerMath.Factorize(n);
        int oddPrimeCount = 0;

        foreach ((BigInteger prime, int exponent) in factors)
        {
            if (prime == 2)
            {
                if (exponent > 1)
                {
                    return false;
                }
            }
            else
            {
                oddPrimeCount++;
                if (oddPrimeCount > 1)
                {
                    return false;
                }
            }
        }

        return oddPrimeCount == 1;
    }

    /// <summary>
    /// Возвращает все первообразные корни из 1 в Z_n.
    /// Если корней не существует, возвращается пустая последовательность.
    /// </summary>
    public static IEnumerable<BigInteger> FindPrimitiveRootsOfUnity(BigInteger n)
    {
        if (n < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "n должно быть не меньше 2.");
        }

        if (!HasPrimitiveRootsOfUnity(n))
        {
            return Array.Empty<BigInteger>();
        }

        if (n == 2)
        {
            return new[] { BigInteger.One };
        }

        BigInteger phi = IntegerMath.EulerPhi(n);
        IReadOnlyList<BigInteger> phiPrimeFactors = IntegerMath.DistinctPrimeFactors(phi);
        BigInteger generator = FindPrimitiveRoot(n, phi, phiPrimeFactors);

        var roots = new List<BigInteger>();
        for (BigInteger i = BigInteger.One; i <= phi; i++)
        {
            if (IntegerMath.Gcd(i, phi) == BigInteger.One)
            {
                roots.Add(BigInteger.ModPow(generator, i, n));
            }
        }

        return roots;
    }

    /// <summary>
    /// Находит один первообразный корень g по модулю modulus.
    /// phi — значение функции Эйлера от modulus,
    /// distinctPrimeFactorsOfPhi — различные простые делители phi.
    /// </summary>
    public static BigInteger FindPrimitiveRoot(
        BigInteger modulus,
        BigInteger phi,
        IReadOnlyCollection<BigInteger> distinctPrimeFactorsOfPhi)
    {
        if (modulus < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть не меньше 2.");
        }

        if (phi <= BigInteger.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(phi), "phi должно быть положительным.");
        }

        if (modulus == 2)
        {
            return BigInteger.One;
        }

        foreach (BigInteger prime in distinctPrimeFactorsOfPhi)
        {
            if (prime <= BigInteger.One || phi % prime != BigInteger.Zero)
            {
                throw new ArgumentException(
                    "Все переданные простые делители должны делить phi.",
                    nameof(distinctPrimeFactorsOfPhi));
            }
        }

        for (BigInteger candidate = 2; candidate < modulus; candidate++)
        {
            if (IntegerMath.Gcd(candidate, modulus) != BigInteger.One)
            {
                continue;
            }

            if (BigInteger.ModPow(candidate, phi, modulus) != BigInteger.One)
            {
                continue;
            }

            bool isPrimitiveRoot = true;
            foreach (BigInteger prime in distinctPrimeFactorsOfPhi)
            {
                if (BigInteger.ModPow(candidate, phi / prime, modulus) == BigInteger.One)
                {
                    isPrimitiveRoot = false;
                    break;
                }
            }

            if (isPrimitiveRoot)
            {
                return candidate;
            }
        }

        throw new InvalidOperationException($"Первообразный корень по модулю {modulus} не найден.");
    }
}
