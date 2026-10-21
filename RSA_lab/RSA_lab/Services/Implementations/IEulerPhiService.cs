using System.Numerics;
using RSA_lab.Core;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.Services.Implementations;

public sealed class EulerPhiService : IEulerPhiService
{
    /// <summary>Верхняя граница n для DFT-формулы (численная устойчивость).</summary>
    public const int DftMaxN = 10_000;

    private readonly IGcdService _gcd;

    public EulerPhiService(IGcdService gcd)
    {
        _gcd = gcd ?? throw new ArgumentNullException(nameof(gcd));
    }

    // ------------------------------------------------------------------
    // 1) По определению: Σ [gcd(k, n) = 1]
    // ------------------------------------------------------------------
    public BigInteger ByDefinition(BigInteger n)
    {
        if (n < 1)
            throw new ArgumentException("n должно быть >= 1.", nameof(n));

        BigInteger count = BigInteger.Zero;
        for (BigInteger k = 1; k <= n; k++)
        {
            if (_gcd.Euclidean(k, n).IsOne)
                count++;
        }
        return count;
    }

    public BigInteger ByCanonicalFactorization(BigInteger n)
    {
        if (n < 1)
            throw new ArgumentException("n должно быть >= 1.", nameof(n));

        if (n.IsOne)
            return BigInteger.One;    // φ(1) = 1 по соглашению

        BigInteger result = BigInteger.One;
        BigInteger remaining = n;

        for (BigInteger p = 2; p * p <= remaining; p++)
        {
            if (remaining % p != 0)
                continue;

            BigInteger power = BigInteger.One;   // p^(a-1)
            while (remaining % p == 0)
            {
                remaining /= p;
                power *= p;
            }

            result *= (power / p) * (p - 1);
        }

        if (remaining > 1)
            result *= remaining - 1;

        return result;
    }

    public BigInteger ByDftFormula(BigInteger n)
    {
        if (n < 1)
            throw new ArgumentException("n должно быть >= 1.", nameof(n));

        if (n > DftMaxN)
            throw new ArgumentException(
                $"n = {n} превышает {DftMaxN}: DFT-формула численно неустойчива при больших n.",
                nameof(n));

        int nInt = (int)n;
        double sum = 0.0;

        for (int k = 1; k <= nInt; k++)
        {
            BigInteger g = _gcd.Euclidean(k, n);
            double angle = 2.0 * Math.PI * k / (double)nInt;
            sum += (double)g * Math.Cos(angle);
        }

        long rounded = (long)Math.Round(sum, MidpointRounding.AwayFromZero);

        if (rounded < 0)
            throw new InvalidOperationException(
                $"DFT-формула дала отрицательное значение {rounded} для n = {n} — ошибка вычислений.");

        return new BigInteger(rounded);
    }
}