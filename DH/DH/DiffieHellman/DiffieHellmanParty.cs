using System.Numerics;
using DH.Core;

namespace DH.DiffieHellman;

/// <summary>
/// Участник протокола Диффи–Хеллмана (Алиса или Боб).
/// </summary>
public sealed class DiffieHellmanParty
{
    public string Name { get; }

    public BigInteger P { get; }

    public BigInteger G { get; }

    public BigInteger PrivateKey { get; }

    public BigInteger PublicKey { get; }

    public DiffieHellmanParty(
        string name,
        BigInteger p,
        BigInteger g,
        BigInteger? privateKey = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Имя участника не может быть пустым.", nameof(name));
        }

        if (p <= 3)
        {
            throw new ArgumentOutOfRangeException(nameof(p), "p должно быть больше 3.");
        }

        if (g < 2 || g >= p)
        {
            throw new ArgumentOutOfRangeException(nameof(g), "g должно лежать в диапазоне [2, p - 1].");
        }

        if (IntegerMath.Gcd(g, p) != BigInteger.One)
        {
            throw new ArgumentException("g должно быть взаимно простым с p.", nameof(g));
        }

        Name = name;
        P = p;
        G = g;
        PrivateKey = privateKey ?? GeneratePrivateKey(p);

        if (PrivateKey < 2 || PrivateKey > p - 2)
        {
            throw new ArgumentOutOfRangeException(
                nameof(privateKey),
                "Приватный ключ должен лежать в диапазоне [2, p - 2].");
        }

        PublicKey = BigInteger.ModPow(g, PrivateKey, p);
    }

    /// <summary>
    /// Вычисляет общий секрет по открытому ключу другого участника.
    /// </summary>
    public BigInteger ComputeSharedSecret(BigInteger otherPublicKey)
    {
        if (otherPublicKey <= BigInteger.One || otherPublicKey >= P)
        {
            throw new ArgumentOutOfRangeException(
                nameof(otherPublicKey),
                "Открытый ключ должен лежать в диапазоне (1, p).");
        }

        return BigInteger.ModPow(otherPublicKey, PrivateKey, P);
    }

    private static BigInteger GeneratePrivateKey(BigInteger p)
    {
        // Значения 2, 3, ..., p - 2: всего p - 3 штук.
        BigInteger count = p - 3;
        return Primality.RandomBelow(count) + 2;
    }
}
