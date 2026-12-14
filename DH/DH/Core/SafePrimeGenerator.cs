using System.Numerics;
using System.Security.Cryptography;

namespace DH.Core;

public readonly record struct SafePrime(BigInteger P, BigInteger Q);

/// <summary>
/// Генерация безопасного простого p = 2q + 1, где q также простое.
/// </summary>
public static class SafePrimeGenerator
{
    public static SafePrime Generate(int bitLength)
    {
        if (bitLength < 5)
        {
            throw new ArgumentOutOfRangeException(nameof(bitLength), "Длина p должна быть не меньше 5 бит.");
        }

        while (true)
        {
            BigInteger q = RandomOdd(bitLength - 1);
            if (!Primality.IsPrime(q))
            {
                continue;
            }

            BigInteger p = (q << 1) + BigInteger.One;
            if (p.GetBitLength() != bitLength)
            {
                continue;
            }

            if (Primality.IsPrime(p))
            {
                return new SafePrime(p, q);
            }
        }
    }

    private static BigInteger RandomOdd(int bitLength)
    {
        int byteCount = (bitLength + 7) / 8;
        byte[] bytes = new byte[byteCount];
        RandomNumberGenerator.Fill(bytes);

        int excessBits = byteCount * 8 - bitLength;
        if (excessBits > 0)
        {
            bytes[^1] &= (byte)(0xFF >> excessBits);
        }

        // Старший бит задаёт нужную длину, младший делает число нечётным.
        bytes[^1] |= (byte)(1 << (bitLength - 1 - 8 * (byteCount - 1)));
        bytes[0] |= 1;

        return new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
    }
}
