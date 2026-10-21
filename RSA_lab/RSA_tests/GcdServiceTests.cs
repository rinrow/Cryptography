using System.Numerics;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.Services.Implementations;
using RSA_tests.Helpers;

namespace RSA_tests;

[TestClass]
public class GcdServiceTests
{
    private GcdService _service = null!;

    [TestInitialize]
    public void Setup() => _service = new GcdService();

    // ------------------------------------------------------------------
    // ЭТАЛОН: наивный перебор делителей (только для небольших чисел)
    // ------------------------------------------------------------------

    private static BigInteger GcdByDefinition(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);
        if (a.IsZero) return b;
        if (b.IsZero) return a;

        BigInteger min = BigInteger.Min(a, b);
        for (BigInteger d = min; d > 1; d--)
        {
            if (a % d == 0 && b % d == 0)
                return d;
        }
        return 1;
    }

    // ------------------------------------------------------------------
    // КЛАССИЧЕСКИЙ ЕВКЛИД
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(48, 18, 6)]
    [DataRow(18, 48, 6)]
    [DataRow(0, 5, 5)]
    [DataRow(5, 0, 5)]
    [DataRow(0, 0, 0)]
    [DataRow(-48, 18, 6)]
    [DataRow(48, -18, 6)]
    [DataRow(-48, -18, 6)]
    [DataRow(17, 13, 1)]
    [DataRow(100, 100, 100)]
    [DataRow(1, 1, 1)]
    public void Euclidean_KnownValues(int a, int b, int expected)
    {
        Assert.AreEqual((BigInteger)expected, _service.Euclidean(a, b));
    }

    [DataTestMethod]
    [DataRow(1, 100)]
    [DataRow(7, 100)]
    [DataRow(13, 100)]
    public void Euclidean_MatchesDefinition(int maxA, int maxB)
    {
        for (int a = -maxA; a <= maxA; a++)
        {
            for (int b = -maxB; b <= maxB; b++)
            {
                BigInteger expected = GcdByDefinition(a, b);
                BigInteger actual = _service.Euclidean(a, b);
                Assert.AreEqual(expected, actual, $"gcd({a},{b})");
            }
        }
    }

    [TestMethod]
    public void Euclidean_LargeNumbers_DoNotThrow()
    {
        BigInteger a = BigInteger.Pow(2, 128);
        BigInteger b = BigInteger.Pow(2, 127);
        Assert.AreEqual(BigInteger.Pow(2, 127), _service.Euclidean(a, b));
    }

    // ------------------------------------------------------------------
    // РАСШИРЕННЫЙ ЕВКЛИД — ИНВАРИАНТ БЕЗУ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(48, 18)]
    [DataRow(18, 48)]
    [DataRow(0, 5)]
    [DataRow(5, 0)]
    [DataRow(-48, 18)]
    [DataRow(48, -18)]
    [DataRow(-48, -18)]
    [DataRow(17, 13)]
    [DataRow(1, 1)]
    [DataRow(1000000007, 998244353)]
    public void ExtendedEuclidean_SatisfiesBezoutIdentity(int a, int b)
    {
        var (g, x, y) = _service.ExtendedEuclidean(a, b);

        Assert.IsTrue(g >= 0, "НОД должен быть неотрицательным");
        Assert.AreEqual((BigInteger)a * x + (BigInteger)b * y, g,
            $"Безу не выполнен: {a}*({x}) + {b}*({y}) = {a * x + b * y}, g = {g}");
    }

    [DataTestMethod]
    [DataRow(48, 18)]
    [DataRow(0, 5)]
    [DataRow(5, 0)]
    [DataRow(-48, 18)]
    [DataRow(17, 13)]
    public void ExtendedEuclidean_GMatchesClassicGcd(int a, int b)
    {
        var (g, _, _) = _service.ExtendedEuclidean(a, b);
        Assert.AreEqual(_service.Euclidean(a, b), g);
    }

    [TestMethod]
    public void ExtendedEuclidean_ZeroZero_ReturnsZeros()
    {
        var (g, x, y) = _service.ExtendedEuclidean(0, 0);
        Assert.AreEqual(BigInteger.Zero, g);
        Assert.AreEqual(BigInteger.Zero, x);
        Assert.AreEqual(BigInteger.Zero, y);
    }

    [TestMethod]
    public void ExtendedEuclidean_MatchesDefinition_AndBezout()
    {
        for (int a = -50; a <= 50; a++)
        {
            for (int b = -50; b <= 50; b++)
            {
                var (g, x, y) = _service.ExtendedEuclidean(a, b);
                BigInteger expected = GcdByDefinition(a, b);
                Assert.AreEqual(expected, g, $"gcd({a},{b})");
                Assert.AreEqual((BigInteger)a * x + (BigInteger)b * y, g,
                    $"Безу для {a},{b}");
            }
        }
    }

    [TestMethod]
    public void ExtendedEuclidean_CoprimeNumbers_BezoutGivesOne()
    {
        // gcd(17, 13) = 1 → найдутся x, y: 17x + 13y = 1
        var (g, x, y) = _service.ExtendedEuclidean(17, 13);
        Assert.AreEqual(BigInteger.One, g);
        Assert.AreEqual(BigInteger.One, 17 * x + 13 * y);
    }

    // ------------------------------------------------------------------
    // БИНАРНЫЙ ЕВКЛИД
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(48, 18, 6)]
    [DataRow(18, 48, 6)]
    [DataRow(0, 5, 5)]
    [DataRow(5, 0, 5)]
    [DataRow(0, 0, 0)]
    [DataRow(-48, 18, 6)]
    [DataRow(48, -18, 6)]
    [DataRow(-48, -18, 6)]
    [DataRow(17, 13, 1)]
    [DataRow(100, 100, 100)]
    [DataRow(1, 1, 1)]
    public void BinaryEuclidean_KnownValues(int a, int b, int expected)
    {
        Assert.AreEqual((BigInteger)expected, _service.BinaryEuclidean(a, b));
    }

    [DataTestMethod]
    [DataRow(1, 100)]
    [DataRow(7, 100)]
    [DataRow(13, 100)]
    public void BinaryEuclidean_MatchesDefinition(int maxA, int maxB)
    {
        for (int a = -maxA; a <= maxA; a++)
        {
            for (int b = -maxB; b <= maxB; b++)
            {
                BigInteger expected = GcdByDefinition(a, b);
                BigInteger actual = _service.BinaryEuclidean(a, b);
                Assert.AreEqual(expected, actual, $"gcd({a},{b})");
            }
        }
    }

    [TestMethod]
    public void BinaryEuclidean_MatchesEuclidean_OnRandomLarge()
    {
        var rng = new Random(12345);
        for (int i = 0; i < 200; i++)
        {
            BigInteger a = RandomBigInteger(rng, 256);
            BigInteger b = RandomBigInteger(rng, 256);
            Assert.AreEqual(_service.Euclidean(a, b), _service.BinaryEuclidean(a, b),
                $"Расхождение на a={a}, b={b}");
        }
    }

    [TestMethod]
    public void BinaryEuclidean_PowerOfTwo_ReturnsCorrect()
    {
        Assert.AreEqual(BigInteger.Pow(2, 50), _service.BinaryEuclidean(BigInteger.Pow(2, 100), BigInteger.Pow(2, 50)));
        Assert.AreEqual(BigInteger.One, _service.BinaryEuclidean(BigInteger.Pow(2, 100), BigInteger.Pow(2, 50) + 1));
    }

    // ------------------------------------------------------------------
    // СОГЛАСОВАННОСТЬ ТРЁХ АЛГОРИТМОВ
    // ------------------------------------------------------------------

    [TestMethod]
    public void AllThreeAlgorithms_Agree()
    {
        var rng = new Random(42);
        for (int i = 0; i < 500; i++)
        {
            BigInteger a = RandomBigInteger(rng, 128);
            BigInteger b = RandomBigInteger(rng, 128);

            BigInteger g1 = _service.Euclidean(a, b);
            BigInteger g2 = _service.BinaryEuclidean(a, b);
            BigInteger g3 = _service.ExtendedEuclidean(a, b).G;

            Assert.AreEqual(g1, g2, $"Евклид vs Бинарный: a={a}, b={b}");
            Assert.AreEqual(g1, g3, $"Евклид vs Расширенный: a={a}, b={b}");
        }
    }

    // ------------------------------------------------------------------
    // ХЕЛПЕР
    // ------------------------------------------------------------------

    private static BigInteger RandomBigInteger(Random rng, int bits)
    {
        byte[] bytes = new byte[bits / 8 + 1];
        rng.NextBytes(bytes);
        bytes[^1] &= 0x7F;   // гарантируем положительность
        return new BigInteger(bytes);
    }
}