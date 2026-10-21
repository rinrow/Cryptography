using System.Numerics;

namespace RSA_lab.PrimalityTests;

public sealed class PrimalityTestParameters
{
    /// <summary>Проверяемое число.</summary>
    public BigInteger Candidate { get; }

    public double MinProbability { get; }

    public PrimalityTestParameters(BigInteger candidate, double minProbability)
    {
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(
                nameof(minProbability),
                minProbability,
                "Минимальная вероятность простоты должна быть в диапазоне [0.5, 1).");

        Candidate = candidate;
        MinProbability = minProbability;
    }
}