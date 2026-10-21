using System.Numerics;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.PrimalityTests;

/// <summary>
/// Вероятностный тест простоты Миллера–Рабина.
/// Одна итерация: разложить n-1 = 2^s * d (d нечётно), вычислить x = a^d mod n,
/// затем серию возведений в квадрат с проверкой x == n-1.
/// Сильнейший из трёх тестов: вероятность ошибки на раунд <= 1/4.
/// </summary>
public sealed class MillerRabinTest : AbstractPrimalityTest
{
    public MillerRabinTest(
        IModPowService powMod,
        IGcdService gcd,
        IQuadraticResidueService quadraticResidue,
        Random? rng = null)
        : base(powMod, gcd, quadraticResidue, rng)
    {
    }

    // Переопределяем: для Миллера–Рабина P(ошибка/раунд) <= 1/4.
    protected override double PerRoundErrorProbability => 0.25;

    protected override bool RunSingleRound(BigInteger n, BigInteger a)
    {
        // Разложение n - 1 = 2^s * d, d нечётно
        BigInteger d = n - 1;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            s++;
        }

        // x = a^d mod n
        BigInteger x = PowMod.PowMod(a, d, n);

        // Если x == 1 или x == n-1 — раунд пройден
        if (x.IsOne || x == n - 1)
            return true;

        // Иначе: до s-1 раз возводим в квадрат
        for (int i = 1; i < s; i++)
        {
            x = PowMod.PowMod(x, 2, n);

            if (x == n - 1)
                return true;     // раунд пройден

            if (x.IsOne)
                return false;    // нетривиальный квадратный корень из 1 — n составное
        }

        // Не дошли до n-1 — свидетель
        return false;
    }
}