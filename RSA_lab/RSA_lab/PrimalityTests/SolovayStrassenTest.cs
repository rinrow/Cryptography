using System.Numerics;
using RSA_lab.Core;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.PrimalityTests;

/// <summary>
/// Вероятностный тест простоты Соловея–Штрассена.
/// Одна итерация: a^((n-1)/2) ≡ (a/n) (mod n), где (a/n) — символ Якоби.
/// Разоблачает числа Кармайкла.
/// </summary>
public sealed class SolovayStrassenTest : AbstractPrimalityTest
{
    public SolovayStrassenTest(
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
        // Левая часть критерия Эйлера
        BigInteger left = PowMod.PowMod(a, (n - 1) / 2, n);

        // Правая часть: символ Якоби, приведённый к диапазону [0, n)
        // Jacobi возвращает -1, 0 или 1; в сравнении по mod n: -1 ≡ n-1.
        int jacobi = QuadraticResidue.Jacobi(a, n);
        BigInteger right = jacobi switch
        {
            0 => BigInteger.Zero,
            1 => BigInteger.One,
            -1 => n - 1,           // -1 ≡ n-1 (mod n)
            _ => throw new InvalidOperationException($"Jacobi вернул {jacobi}, ожидалось -1, 0 или 1.")
        };

        // Левая часть тоже приводится к [0, n) — PowMod уже это гарантирует.
        return left == right;
    }
}