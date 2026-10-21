using System.Numerics;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.PrimalityTests;

/// <summary>
/// Вероятностный тест простоты Ферма.
/// Одна итерация: a^(n-1) ≡ 1 (mod n).
/// Не разоблачает числа Кармайкла (561, 1105, 1729, ...).
/// </summary>
public sealed class FermatTest : AbstractPrimalityTest
{
    public FermatTest(
        IModPowService powMod,
        IGcdService gcd,
        IQuadraticResidueService quadraticResidue,
        Random? rng = null)
        : base(powMod, gcd, quadraticResidue, rng)
    {
    }

    // PerRoundErrorProbability = 0.5 — наследуется по умолчанию.

    protected override bool RunSingleRound(BigInteger n, BigInteger a)
    {
        // Малая теорема Ферма: a^(n-1) ≡ 1 (mod n)
        BigInteger residue = PowMod.PowMod(a, n - 1, n);
        return residue.IsOne;
    }
}