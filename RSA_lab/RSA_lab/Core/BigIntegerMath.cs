using System.Numerics;

namespace RSA_lab.Core;

public static class BigIntegerMath
{
    /// <summary>Неотрицательный остаток: 0 <= result < m.</summary>
    public static BigInteger Mod(BigInteger a, BigInteger m)
    {
        if (m <= 0)
            throw new ArgumentException("m должен быть положительным.", nameof(m));

        BigInteger r = a % m;
        return r.Sign < 0 ? r + m : r;
    }
}
