using System.Numerics;

namespace DH.Core;

/// <summary>
/// Арифметические операции, необходимые для лабораторной работы.
/// Реализации намеренно написаны вручную; из стандартной библиотеки
/// используется только BigInteger.
/// </summary>
public static class IntegerMath
{
    public static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        while (b != BigInteger.Zero)
        {
            BigInteger remainder = a % b;
            a = b;
            b = remainder;
        }

        return a;
    }

    public static BigInteger ModPow(BigInteger value, BigInteger exponent, BigInteger modulus)
    {
        if (modulus <= BigInteger.One)
        {
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть больше 1.");
        }

        if (exponent < BigInteger.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(exponent), "Показатель степени не может быть отрицательным.");
        }

        return BigInteger.ModPow(value, exponent, modulus);
    }

    /// <summary>
    /// Функция Эйлера phi(n).
    /// </summary>
    public static BigInteger EulerPhi(BigInteger n)
    {
        if (n < BigInteger.One)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "n должно быть натуральным числом.");
        }

        if (n == BigInteger.One)
        {
            return BigInteger.One;
        }

        BigInteger result = n;
        foreach (BigInteger prime in DistinctPrimeFactors(n))
        {
            result = result / prime * (prime - BigInteger.One);
        }

        return result;
    }

    /// <summary>
    /// Разложение числа на простые множители пробным делением.
    /// Этого достаточно для диапазона лабораторной работы (n <= 10^5).
    /// </summary>
    public static IReadOnlyDictionary<BigInteger, int> Factorize(BigInteger n)
    {
        if (n < BigInteger.One)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "n должно быть натуральным числом.");
        }

        var factors = new Dictionary<BigInteger, int>();
        if (n == BigInteger.One)
        {
            return factors;
        }

        BigInteger remaining = n;
        int exponent = 0;

        while (remaining % 2 == 0)
        {
            remaining /= 2;
            exponent++;
        }

        if (exponent > 0)
        {
            factors[2] = exponent;
        }

        for (BigInteger divisor = 3; divisor * divisor <= remaining; divisor += 2)
        {
            exponent = 0;
            while (remaining % divisor == 0)
            {
                remaining /= divisor;
                exponent++;
            }

            if (exponent > 0)
            {
                factors[divisor] = exponent;
            }
        }

        if (remaining > BigInteger.One)
        {
            factors[remaining] = 1;
        }

        return factors;
    }

    public static IReadOnlyList<BigInteger> DistinctPrimeFactors(BigInteger n)
    {
        return Factorize(n).Keys.ToArray();
    }
}
