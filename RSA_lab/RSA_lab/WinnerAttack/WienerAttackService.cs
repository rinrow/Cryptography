using System.Numerics;
using RSA_lab.Core;
using RSA_lab.RSA.Models;
using RSA_lab.WienerAttack.Interfaces;
using RSA_lab.WienerAttack.Models;

namespace RSA_lab.WienerAttack;

/// <summary>
/// Stateless-реализация атаки Винера на открытый ключ RSA (e, n).
///
/// Условие уязвимости: d &lt; N^0.25 / 3.
/// Атака: разложить e/n в цепную дробь; для каждой подходящей дроби k/d
/// вычислить φ = (e·d − 1)/k и попытаться восстановить p, q как корни
/// x² − (n − φ + 1)x + n = 0.
/// </summary>
public sealed class WienerAttackService : IWienerAttackService
{
    public WienerAttackResult Attack(RsaPublicKey publicKey)
    {
        if (publicKey is null)
            throw new ArgumentNullException(nameof(publicKey));

        BigInteger e = publicKey.E;
        BigInteger n = publicKey.N;

        if (e <= 1 || n <= 1)
            throw new ArgumentException("Некорректный открытый ключ: e > 1, n > 1.", nameof(publicKey));

        var convergents = new List<ContinuedFractionConvergent>();

        int index = 0;
        foreach (var (k, d) in ContinuedFraction.Convergents(e, n))
        {
            convergents.Add(new ContinuedFractionConvergent(index++, k, d));

            // k = 0 — не подходит (e·d − 1 должно делиться на k)
            if (k.IsZero)
                continue;

            // φ = (e·d − 1) / k — должно быть целым
            BigInteger edMinus1 = e * d - 1;
            if (edMinus1 % k != 0)
                continue;

            BigInteger phi = edMinus1 / k;

            // Решаем x² − (n − φ + 1)x + n = 0
            BigInteger sum = n - phi + 1;    // p + q
            BigInteger product = n;          // p * q

            BigInteger discriminant = sum * sum - 4 * product;
            if (discriminant < 0)
                continue;

            BigInteger sqrtDisc = IntegerSqrt(discriminant);
            if (sqrtDisc * sqrtDisc != discriminant)
                continue;   // дискриминант не полный квадрат

            // Корни: (sum ± sqrtDisc) / 2
            BigInteger numerator1 = sum + sqrtDisc;
            BigInteger numerator2 = sum - sqrtDisc;

            if (!numerator1.IsEven || !numerator2.IsEven)
                continue;   // корни не целые

            BigInteger p = numerator1 / 2;
            BigInteger q = numerator2 / 2;

            // Проверка: p * q == n и φ == (p-1)(q-1)
            if (p * q != n)
                continue;
            if ((p - 1) * (q - 1) != phi)
                continue;

            return new WienerAttackResult
            {
                Success = true,
                D = d,
                Phi = phi,
                Convergents = convergents
            };
        }

        // Атака не удалась: ключ не уязвим (d >= N^0.25 / 3)
        return new WienerAttackResult
        {
            Success = false,
            D = null,
            Phi = null,
            Convergents = convergents
        };
    }

    /// <summary>Целочисленный квадратный корень (floor) через Newton.</summary>
    private static BigInteger IntegerSqrt(BigInteger n)
    {
        if (n < 0) throw new ArgumentException("n < 0", nameof(n));
        if (n < 2) return n;

        BigInteger x = BigInteger.One << ((int)(n.GetBitLength() + 1) / 2);

        while (true)
        {
            BigInteger y = (x + n / x) >> 1;
            if (y >= x)
                return x;
            x = y;
        }
    }
}