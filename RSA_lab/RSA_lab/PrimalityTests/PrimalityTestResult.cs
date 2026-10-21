using System.Numerics;

namespace RSA_lab.PrimalityTests;

/// <summary>
/// Результат вероятностного теста простоты.
/// </summary>
public sealed class PrimalityTestResult
{
    /// <summary>Проверяемое число (для удобства логов/демонстраций).</summary>
    public BigInteger Candidate { get; }

    /// <summary>
    /// true  — «вероятно простое» с вероятностью не меньше AchievedProbability;
    /// false — гарантированно составное (найден свидетель).
    /// </summary>
    public bool IsProbablePrime { get; }

    /// <summary>Фактически выполненных раундов (может быть меньше запланированных при раннем выходе).</summary>
    public int RoundsPerformed { get; }

    /// <summary>
    /// Достигнутая нижняя оценка вероятности простоты:
    /// 1 − PerRoundErrorProbability^RoundsPerformed.
    /// Для составного (IsProbablePrime = false) равна 0 — вердикт достоверный.
    /// </summary>
    public double AchievedProbability { get; }

    public PrimalityTestResult(
        BigInteger candidate,
        bool isProbablePrime,
        int roundsPerformed,
        double achievedProbability)
    {
        Candidate = candidate;
        IsProbablePrime = isProbablePrime;
        RoundsPerformed = roundsPerformed;
        AchievedProbability = achievedProbability;
    }
}