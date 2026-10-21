using System.Numerics;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.Services.Implementations;
using RSA_tests.Helpers;

namespace RSA_tests;

[TestClass]
public class EulerPhiServiceTests
{
    private EulerPhiService _service = null!;

    [TestInitialize]
    public void Setup()
    {
        _service = new EulerPhiService(new GcdService());
    }

    // ------------------------------------------------------------------
    // ЭТАЛОН: наивный перебор для маленьких n (независим от всех трёх методов)
    // ------------------------------------------------------------------

    private static BigInteger PhiByNaiveCount(BigInteger n)
    {
        if (n < 1) throw new ArgumentException();
        BigInteger count = 0;
        for (BigInteger k = 1; k <= n; k++)
        {
            if (BigInteger.GreatestCommonDivisor(k, n).IsOne)
                count++;
        }
        return count;
    }

    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [TestMethod]
    public void Constructor_NullGcd_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new EulerPhiService(null!));
    }

    // ------------------------------------------------------------------
    // ВАЛИДАЦИЯ n < 1
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0)]
    [DataRow(-1)]
    [DataRow(-100)]
    public void AllMethods_InvalidN_Throw(int n)
    {
        Assert.Throws<ArgumentException>(() => _service.ByDefinition(n));
        Assert.Throws<ArgumentException>(() => _service.ByCanonicalFactorization(n));
        Assert.Throws<ArgumentException>(() => _service.ByDftFormula(n));
    }

    // ------------------------------------------------------------------
    // ИЗВЕСТНЫЕ ЗНАЧЕНИЯ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(1, 1)]
    [DataRow(2, 1)]
    [DataRow(3, 2)]
    [DataRow(4, 2)]
    [DataRow(5, 4)]
    [DataRow(6, 2)]
    [DataRow(7, 6)]
    [DataRow(8, 4)]
    [DataRow(9, 6)]
    [DataRow(10, 4)]
    [DataRow(12, 4)]
    [DataRow(15, 8)]
    [DataRow(16, 8)]
    [DataRow(17, 16)]
    [DataRow(24, 8)]
    [DataRow(30, 8)]
    [DataRow(36, 12)]
    [DataRow(97, 96)]    // простое
    [DataRow(100, 40)]
    public void KnownValues_AllMethods(int n, int expected)
    {
        Assert.AreEqual((BigInteger)expected, _service.ByDefinition(n), $"ByDefinition({n})");
        Assert.AreEqual((BigInteger)expected, _service.ByCanonicalFactorization(n), $"ByCanonicalFactorization({n})");
        Assert.AreEqual((BigInteger)expected, _service.ByDftFormula(n), $"ByDftFormula({n})");
    }

    // ------------------------------------------------------------------
    // СРАВНЕНИЕ С НЕЗАВИСИМЫМ ЭТАЛОНОМ (n = 1..200)
    // ------------------------------------------------------------------

    [TestMethod]
    public void AllMethods_MatchNaiveReference_ForSmallN()
    {
        for (int n = 1; n <= 200; n++)
        {
            BigInteger expected = PhiByNaiveCount(n);
            Assert.AreEqual(expected, _service.ByDefinition(n), $"ByDefinition({n})");
            Assert.AreEqual(expected, _service.ByCanonicalFactorization(n), $"ByCanonicalFactorization({n})");
            Assert.AreEqual(expected, _service.ByDftFormula(n), $"ByDftFormula({n})");
        }
    }

    // ------------------------------------------------------------------
    // СВОЙСТВА φ
    // ------------------------------------------------------------------

    [TestMethod]
    public void PhiOfPrime_IsPminusOne()
    {
        int[] primes = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 97, 101 };
        foreach (int p in primes)
        {
            BigInteger expected = p - 1;
            Assert.AreEqual(expected, _service.ByCanonicalFactorization(p), $"φ({p})");
        }
    }

    [TestMethod]
    public void PhiOfPrimePower_IsFormula()
    {
        // φ(p^a) = p^(a-1) * (p-1)
        (int p, int a)[] cases = { (2, 10), (3, 5), (5, 4), (7, 3), (11, 2) };
        foreach (var (p, a) in cases)
        {
            BigInteger n = BigInteger.Pow(p, a);
            BigInteger expected = BigInteger.Pow(p, a - 1) * (p - 1);
            Assert.AreEqual(expected, _service.ByCanonicalFactorization(n), $"φ({p}^{a})");
        }
    }

    [TestMethod]
    public void PhiOfProduct_IsMultiplicative_ForCoprime()
    {
        // a, b взаимно просты → φ(ab) = φ(a)φ(b)
        (int a, int b)[] cases = { (3, 4), (5, 7), (8, 9), (11, 13), (7, 16) };
        foreach (var (a, b) in cases)
        {
            BigInteger phiA = _service.ByCanonicalFactorization(a);
            BigInteger phiB = _service.ByCanonicalFactorization(b);
            BigInteger phiAB = _service.ByCanonicalFactorization(a * b);
            Assert.AreEqual(phiA * phiB, phiAB, $"φ({a}·{b})");
        }
    }

    // ------------------------------------------------------------------
    // DFT — ОГРАНИЧЕНИЕ И ГРАНИЦЫ
    // ------------------------------------------------------------------

    [TestMethod]
    public void DftFormula_AboveLimit_Throws()
    {
        Assert.Throws<ArgumentException>(
            () => _service.ByDftFormula(EulerPhiService.DftMaxN + 1));
    }

    [TestMethod]
    public void DftFormula_AtLimit_DoesNotThrow()
    {
        // n = 10000 = 2^4 * 5^4 → φ = 10000 * (1/2) * (4/5) = 4000
        BigInteger result = _service.ByDftFormula(EulerPhiService.DftMaxN);
        Assert.AreEqual((BigInteger)4000, result);
    }

    // ------------------------------------------------------------------
    // СОГЛАСОВАННОСТЬ ВСЕХ ТРЁХ МЕТОДОВ
    // ------------------------------------------------------------------

    [TestMethod]
    public void AllThreeMethods_Agree_OnRandomN()
    {
        var rng = new Random(12345);
        for (int i = 0; i < 50; i++)
        {
            int n = rng.Next(1, EulerPhiService.DftMaxN + 1);

            BigInteger d1 = _service.ByDefinition(n);              // медленно, но эталон
            BigInteger d2 = _service.ByCanonicalFactorization(n);
            BigInteger d3 = _service.ByDftFormula(n);

            Assert.AreEqual(d1, d2, $"ByDefinition vs ByCanonicalFactorization на n={n}");
            Assert.AreEqual(d1, d3, $"ByDefinition vs ByDftFormula на n={n}");
        }
    }

    // ------------------------------------------------------------------
    // КРУПНЫЕ ЧИСЛА (только каноническое разложение — остальные непрактичны)
    // ------------------------------------------------------------------

    [TestMethod]
    public void CanonicalFactorization_LargeN_DoesNotThrow()
    {
        // 2^50 → φ = 2^49
        BigInteger n = BigInteger.Pow(2, 50);
        Assert.AreEqual(BigInteger.Pow(2, 49), _service.ByCanonicalFactorization(n));
    }
}