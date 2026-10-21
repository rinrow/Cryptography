using System.Numerics;
using RSA_lab.Services.Interfaces;
using RSA_lab.Core;

namespace RSA_lab.Services.Implementations;

public class ModPowService : IModPowService
{
    public BigInteger PowMod(BigInteger baseValue, BigInteger exponent, BigInteger modulus)
    {
        if (modulus <= 0)
            throw new ArgumentException("modulus должен быть положительным.", nameof(modulus));
        if (exponent < 0)
            throw new ArgumentException("exponent должен быть неотрицательным.", nameof(exponent));

        BigInteger res = BigInteger.One;
        baseValue = BigIntegerMath.Mod(baseValue, modulus);
        while (exponent > 0)
        {
            if (!exponent.IsEven)
                res = BigIntegerMath.Mod(res * baseValue, modulus);

            exponent >>= 1;
            baseValue = BigIntegerMath.Mod(baseValue * baseValue, modulus);
        }

        return res;
    }
}
