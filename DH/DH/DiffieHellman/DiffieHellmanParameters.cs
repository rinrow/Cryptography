using System.Numerics;
using DH.Core;
using DH.PrimitiveRoots;

namespace DH.DiffieHellman;

/// <summary>
/// Публичные параметры протокола Диффи–Хеллмана.
/// </summary>
public sealed record DiffieHellmanParameters(BigInteger P, BigInteger G)
{
    /// <summary>
    /// Генерирует безопасное простое p = 2q + 1 и первообразный корень g по модулю p.
    /// </summary>
    public static DiffieHellmanParameters Generate(int bitLength = 128)
    {
        SafePrime safePrime = SafePrimeGenerator.Generate(bitLength);
        BigInteger p = safePrime.P;
        BigInteger q = safePrime.Q;

        BigInteger phi = p - BigInteger.One;
        BigInteger[] phiPrimeFactors = q == 2
            ? new[] { new BigInteger(2) }
            : new[] { new BigInteger(2), q };

        BigInteger g = PrimitiveRootsOfUnity.FindPrimitiveRoot(p, phi, phiPrimeFactors);
        return new DiffieHellmanParameters(p, g);
    }
}
