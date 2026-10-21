using System.Numerics;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.Services.Implementations;

public sealed class CarmichaelService : ICarmichaelService
{
    private readonly IGcdService _gcd;

    public CarmichaelService(IGcdService gcd)
    {
        _gcd = gcd ?? throw new ArgumentNullException(nameof(gcd));
    }

    public BigInteger Compute(BigInteger n)
    {
        if (n < 1)
            throw new ArgumentException("n должно быть >= 1.", nameof(n));

        if (n.IsOne)
            return BigInteger.One;    // λ(1) = 1 по соглашению

        BigInteger result = BigInteger.One;
        BigInteger remaining = n;

        for (BigInteger p = 2; p * p <= remaining; p++)
        {
            if (remaining % p != 0)
                continue;

            // Считаем степень a: p^a | n
            int exponent = 0;
            BigInteger power = BigInteger.One;    // p^a
            while (remaining % p == 0)
            {
                remaining /= p;
                power *= p;
                exponent++;
            }

            BigInteger lambdaPrimePower = LambdaPrimePower(p, exponent, power);
            result = Lcm(result, lambdaPrimePower);
        }

        // Остаток > 1 — простой множитель в первой степени (a = 1)
        if (remaining > 1)
        {
            // λ(p) = p - 1 для любого простого p, включая p = 2 (λ(2) = 1 = 2 - 1). ✔
            result = Lcm(result, remaining - 1);
        }

        return result;
    }

    // ------------------------------------------------------------------
    // λ(p^a)
    // ------------------------------------------------------------------
    private static BigInteger LambdaPrimePower(BigInteger p, int a, BigInteger pPowA)
    {
        // Нечётное простое: λ(p^a) = φ(p^a) = p^(a-1) * (p - 1)
        if (p != 2)
            return (pPowA / p) * (p - 1);

        // p = 2 — особые случаи
        return a switch
        {
            1 => BigInteger.One,                    // λ(2) = 1
            2 => new BigInteger(2),                 // λ(4) = 2
            _ => BigInteger.Pow(2, a - 2)           // λ(2^a) = 2^(a-2), a >= 3
        };
    }

    private BigInteger Lcm(BigInteger a, BigInteger b)
    {
        if (a.IsZero || b.IsZero)
            return BigInteger.Zero;

        BigInteger g = _gcd.Euclidean(a, b);
        return BigInteger.Abs(a / g * b);
    }
}