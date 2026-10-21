using System.Numerics;

namespace RSA_lab.Core;

/// <summary>
/// Разложение рационального числа в цепную дробь и вычисление подходящих дробей.
/// </summary>
public static class ContinuedFraction
{
    /// <summary>
    /// Разложить num/den в цепную дробь: вернуть последовательность неполных частных [a0; a1, a2, ...].
    /// Требует den > 0.
    /// </summary>
    public static IReadOnlyList<BigInteger> Expand(BigInteger num, BigInteger den)
    {
        if (den <= 0)
            throw new ArgumentException("Знаменатель должен быть положительным.", nameof(den));

        var result = new List<BigInteger>();
        while (true)
        {
            BigInteger a = BigInteger.Divide(num, den);   // floor для неотрицательных, но num может быть отрицательным
            result.Add(a);

            BigInteger r = num - a * den;
            if (r.IsZero)
                break;

            num = den;
            den = r;
        }
        return result;
    }

    /// <summary>
    /// Подходящие дроби разложения num/den в цепную дробь.
    /// Возвращает пары (p_i, q_i) — числитель/знаменатель i-й подходящей дроби.
    /// Рекуррентно: p_i = a_i·p_{i-1} + p_{i-2}, q_i = a_i·q_{i-1} + q_{i-2},
    /// p_{-2}=0, p_{-1}=1, q_{-2}=1, q_{-1}=0.
    /// </summary>
    public static IEnumerable<(BigInteger Numerator, BigInteger Denominator)> Convergents(
        BigInteger num, BigInteger den)
    {
        var partialQuotients = Expand(num, den);

        BigInteger pPrevPrev = 0, pPrev = 1;
        BigInteger qPrevPrev = 1, qPrev = 0;

        for (int i = 0; i < partialQuotients.Count; i++)
        {
            BigInteger a = partialQuotients[i];
            BigInteger p = a * pPrev + pPrevPrev;
            BigInteger q = a * qPrev + qPrevPrev;

            yield return (p, q);

            pPrevPrev = pPrev; pPrev = p;
            qPrevPrev = qPrev; qPrev = q;
        }
    }
}