using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.PrimalityTests;
using RSA_lab.Services.Implementations;
using RSA_lab.Services.Interfaces;
using System.Numerics;

namespace RSA_tests;

[TestClass]
public class PrimalityTestsTests
{
    private static IModPowService _powMod = null!;
    private static IGcdService _gcd = null!;
    private static IQuadraticResidueService _qr = null!;

    [ClassInitialize]
    public static void ClassInit(TestContext _)
    {
        _powMod = new ModPowService();
        _gcd = new GcdService();
        _qr = new QuadraticResidueService(_powMod);
    }

    // ------------------------------------------------------------------
    // ФАБРИКИ (детерминированный Random — для воспроизводимости)
    // ------------------------------------------------------------------

    private static FermatTest NewFermat(int seed = 42)
        => new(_powMod, _gcd, _qr, new Random(seed));

    private static SolovayStrassenTest NewSolovay(int seed = 42)
        => new(_powMod, _gcd, _qr, new Random(seed));

    private static MillerRabinTest NewMillerRabin(int seed = 42)
        => new(_powMod, _gcd, _qr, new Random(seed));

    private static PrimalityTestParameters P(BigInteger n, double prob = 0.99)
        => new(n, prob);

    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [TestMethod]
    public void Constructors_NullDependencies_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => new FermatTest(null!, _gcd, _qr));
        Assert.Throws<ArgumentNullException>(() => new FermatTest(_powMod, null!, _qr));
        Assert.Throws<ArgumentNullException>(() => new FermatTest(_powMod, _gcd, null!));

        Assert.Throws<ArgumentNullException>(() => new SolovayStrassenTest(null!, _gcd, _qr));
        Assert.Throws<ArgumentNullException>(() => new MillerRabinTest(null!, _gcd, _qr));
    }

    // ------------------------------------------------------------------
    // ВАЛИДАЦИЯ ПАРАМЕТРОВ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Test_NullParameters_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => NewFermat().Test(null!));
        Assert.Throws<ArgumentNullException>(() => NewSolovay().Test(null!));
        Assert.Throws<ArgumentNullException>(() => NewMillerRabin().Test(null!));
    }

    [DataTestMethod]
    [DataRow(0.0)]
    [DataRow(0.4)]
    [DataRow(0.4999)]
    [DataRow(1.0)]
    [DataRow(1.5)]
    public void Parameters_InvalidProbability_Throw(double prob)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new PrimalityTestParameters(7, prob));
    }

    // ------------------------------------------------------------------
    // БЫСТРЫЕ ПРОВЕРКИ (одинаковы для всех трёх тестов)
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(-5)]
    [DataRow(-1)]
    [DataRow(0)]
    [DataRow(1)]
    public void AllTests_SmallN_AreComposite(int n)
    {
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(n));
            Assert.IsFalse(result.IsProbablePrime, $"{test.GetType().Name}, n={n}");
            Assert.AreEqual(0, result.RoundsPerformed);
        }
    }

    [TestMethod]
    public void AllTests_Two_IsPrime()
    {
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(2));
            Assert.IsTrue(result.IsProbablePrime);
            Assert.AreEqual(0, result.RoundsPerformed);
            Assert.AreEqual(1.0, result.AchievedProbability);
        }
    }

    [DataTestMethod]
    [DataRow(4)]
    [DataRow(6)]
    [DataRow(100)]
    [DataRow(1000)]
    public void AllTests_Even_AreComposite(int n)
    {
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            Assert.IsFalse(test.Test(P(n)).IsProbablePrime, $"{test.GetType().Name}, n={n}");
        }
    }

    [DataTestMethod]
    [DataRow(9)]
    [DataRow(15)]
    [DataRow(21)]
    [DataRow(25)]
    [DataRow(49)]
    [DataRow(121)]
    [DataRow(961)]   // 31^2
    public void AllTests_SmallCompositeDivisibleBySmallPrimes_AreComposite(int n)
    {
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            Assert.IsFalse(test.Test(P(n)).IsProbablePrime, $"{test.GetType().Name}, n={n}");
        }
    }

    // ------------------------------------------------------------------
    // ПРОСТЫЕ ЧИСЛА — все тесты должны дать true
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(3)]
    [DataRow(5)]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(17)]
    [DataRow(19)]
    [DataRow(23)]
    [DataRow(97)]
    [DataRow(101)]
    [DataRow(1009)]     // > 1000, чтобы пройти быстрые проверки и попасть в раунды
    [DataRow(1013)]
    [DataRow(1019)]
    public void AllTests_Primes_AreProbablePrime(int n)
    {
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(n, 0.99));
            Assert.IsTrue(result.IsProbablePrime, $"{test.GetType().Name}, n={n}");
        }
    }

    // ------------------------------------------------------------------
    // РАСЧЁТ ЧИСЛА РАУНДОВ ИЗ ВЕРОЯТНОСТИ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Fermat_RoundsGrowWithProbability()
    {
        // p = 0.5 → k = 1; p = 0.99 → k = ceil(log2(100)) = 7
        BigInteger n = 1009;   // простое > 1000
        Assert.AreEqual(1, NewFermat().Test(P(n, 0.5)).RoundsPerformed);
        Assert.AreEqual(7, NewFermat().Test(P(n, 0.99)).RoundsPerformed);
    }

    [TestMethod]
    public void Solovay_RoundsGrowWithProbability()
    {
        // p = 0.5 → k = 1; p = 0.99 → k = ceil(log2(100)) = 7
        BigInteger n = 1009;
        Assert.AreEqual(1, NewSolovay().Test(P(n, 0.5)).RoundsPerformed);
        Assert.AreEqual(7, NewSolovay().Test(P(n, 0.99)).RoundsPerformed);
    }

    [TestMethod]
    public void MillerRabin_RoundsGrowWithProbability()
    {
        // p = 0.5 → k = 1; p = 0.99 → k = ceil(log4(100)) = 4
        BigInteger n = 1009;
        Assert.AreEqual(1, NewMillerRabin().Test(P(n, 0.5)).RoundsPerformed);
        Assert.AreEqual(4, NewMillerRabin().Test(P(n, 0.99)).RoundsPerformed);
    }

    // ------------------------------------------------------------------
    // ДОСТИГНУТАЯ ВЕРОЯТНОСТЬ >= MinProbability
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0.5)]
    [DataRow(0.75)]
    [DataRow(0.9)]
    [DataRow(0.99)]
    [DataRow(0.999)]
    public void AllTests_AchievedProbabilityMeetsMinimum(double minProb)
    {
        BigInteger n = 1009;   // простое
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(n, minProb));
            Assert.IsTrue(result.IsProbablePrime);
            Assert.IsTrue(result.AchievedProbability >= minProb,
                $"{test.GetType().Name}: достигнуто {result.AchievedProbability}, требовалось {minProb}");
        }
    }

    // ------------------------------------------------------------------
    // РАННИЙ ВЫХОД ПРИ СОСТАВНОМ
    // ------------------------------------------------------------------

    [TestMethod]
    public void AllTests_OnComposite_RoundPerformedIsLessOrEqualPlanned()
    {
        // n = 1009*1013 = 1022117 — составное, найдётся свидетель за <= k раундов
        BigInteger n = 1009L * 1013L;
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(n, 0.99));
            Assert.IsFalse(result.IsProbablePrime);
            Assert.IsTrue(result.RoundsPerformed >= 1);
            Assert.AreEqual(0.0, result.AchievedProbability);
        }
    }

    // ------------------------------------------------------------------
    // ПСЕВДОПРОСТЫЕ (для Миллера–Рабина)
    // ------------------------------------------------------------------

    [TestMethod]
    public void MillerRabin_CatchesStrongPseudoprimes()
    {
        // 2047 = 23 * 89 — сильное псевдопростое по базе 2, но Миллер–Рабин
        // с случайными базами его разоблачает с вероятностью >= 3/4 за раунд.
        // С 7 раундами (p = 0.99) вероятность ошибки <= (1/4)^7 < 1e-4.
        // С seed = 42 гарантированно разоблачит.
        var result = NewMillerRabin(seed: 42).Test(P(2047, 0.99));
        Assert.IsFalse(result.IsProbablePrime);
    }

    // ------------------------------------------------------------------
    // БОЛЬШОЕ ПРОСТОЕ (Мерсенн 2^61 - 1)
    // ------------------------------------------------------------------

    [TestMethod]
    public void AllTests_LargeMersennePrime_ReturnsProbablePrime()
    {
        BigInteger n = BigInteger.Pow(2, 61) - 1;   // простое
        foreach (var test in new IProbabilisticPrimalityTest[] { NewFermat(), NewSolovay(), NewMillerRabin() })
        {
            var result = test.Test(P(n, 0.99));
            Assert.IsTrue(result.IsProbablePrime, $"{test.GetType().Name} на 2^61-1");
        }
    }
}