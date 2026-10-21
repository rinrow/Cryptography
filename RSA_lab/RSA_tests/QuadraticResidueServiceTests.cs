using RSA_lab.Services.Implementations;
using RSA_tests.Helpers;
using System.Numerics;

namespace RSA_tests.Tests;

[TestClass]
public class QuadraticResidueServiceTests
{
    private QuadraticResidueService _service = null!;

    [TestInitialize]
    public void Setup()
    {
        _service = new QuadraticResidueService(new ModPowService());
    }

    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [TestMethod]
    public void Constructor_NullPowMod_Throws()
    {
        Assert.Throws<ArgumentNullException>(
            () => new QuadraticResidueService(null!));
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — ВАЛИДАЦИЯ АРГУМЕНТОВ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(2)]   // чётное
    [DataRow(4)]
    [DataRow(0)]
    [DataRow(-3)]
    [DataRow(-7)]
    public void Legendre_InvalidModulus_Throws(int p)
    {
        Assert.Throws<ArgumentException>(
            () => _service.Legendre(5, p));
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — СРАВНЕНИЕ С ЭТАЛОНОМ (перебор квадратов)
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(3)]
    [DataRow(5)]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(17)]
    [DataRow(19)]
    [DataRow(23)]
    [DataRow(29)]
    [DataRow(31)]
    [DataRow(37)]
    [DataRow(41)]
    [DataRow(43)]
    [DataRow(47)]
    [DataRow(97)]
    [DataRow(101)]
    public void Legendre_MatchesDefinition_ForAllResidues(int p)
    {
        for (int a = 0; a < p; a++)
        {
            int expected = ReferenceImplementations.LegendreByDefinition(a, p);
            int actual = _service.Legendre(a, p);
            Assert.AreEqual(expected, actual,
                $"Лежандр ({a}/{p}): ожидалось {expected}, получено {actual}");
        }
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — ИЗВЕСТНЫЕ ЗНАЧЕНИЯ
    // ------------------------------------------------------------------

    [DataTestMethod]
    // p = 7: вычеты {1, 2, 4}, невычеты {3, 5, 6}
    [DataRow(0, 7, 0)]
    [DataRow(1, 7, 1)]
    [DataRow(2, 7, 1)]
    [DataRow(3, 7, -1)]
    [DataRow(4, 7, 1)]
    [DataRow(5, 7, -1)]
    [DataRow(6, 7, -1)]
    // p = 11: вычеты {1, 3, 4, 5, 9}
    [DataRow(1, 11, 1)]
    [DataRow(2, 11, -1)]
    [DataRow(3, 11, 1)]
    [DataRow(4, 11, 1)]
    [DataRow(5, 11, 1)]
    [DataRow(6, 11, -1)]
    [DataRow(7, 11, -1)]
    [DataRow(8, 11, -1)]
    [DataRow(9, 11, 1)]
    [DataRow(10, 11, -1)]
    public void Legendre_KnownValues(int a, int p, int expected)
    {
        Assert.AreEqual(expected, _service.Legendre(a, p));
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — ПЕРИОДИЧНОСТЬ ПО a: (a/p) = (a mod p / p)
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(97)]
    public void Legendre_IsPeriodicInA(int p)
    {
        for (int a = -3 * p; a <= 3 * p; a++)
        {
            int reduced = _service.Legendre(a % p, p);
            int direct = _service.Legendre(a, p);
            Assert.AreEqual(reduced, direct,
                $"Периодичность нарушена: a={a}, p={p}");
        }
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — МУЛЬТИПЛИКАТИВНОСТЬ: (ab/p) = (a/p)(b/p)
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(17)]
    [DataRow(19)]
    public void Legendre_IsMultiplicative(int p)
    {
        for (int a = 1; a < p; a++)
        {
            for (int b = 1; b < p; b++)
            {
                int left = _service.Legendre(a * b, p);
                int right = _service.Legendre(a, p) * _service.Legendre(b, p);
                Assert.AreEqual(right, left,
                    $"Мультипликативность нарушена: a={a}, b={b}, p={p}");
            }
        }
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — КРИТЕРИЙ ЭЙЛЕРА (независимая проверка)
    // a^((p-1)/2) mod p должно давать 1 или p-1
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(101)]
    public void Legendre_AgreesWithEulerCriterion(int p)
    {
        var powMod = new ModPowService();
        for (int a = 1; a < p; a++)
        {
            BigInteger euler = powMod.PowMod(a, (p - 1) / 2, p);
            int expected = euler == 1 ? 1 : -1;
            int actual = _service.Legendre(a, p);
            Assert.AreEqual(expected, actual,
                $"Критерий Эйлера не совпал для a={a}, p={p}");
        }
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — КВАДРАТИЧНЫЕ ВЫЧЕТЫ: (x^2/p) = 1 для x != 0
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(7)]
    [DataRow(11)]
    [DataRow(13)]
    [DataRow(101)]
    public void Legendre_QuadraticResiduesAreOne(int p)
    {
        for (int x = 1; x < p; x++)
        {
            int value = _service.Legendre((long)x * x, p);
            Assert.AreEqual(1, value,
                $"({x * x}/{p}) должно быть 1, получено {value}");
        }
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — БОЛЬШИЕ ЧИСЛА
    // ------------------------------------------------------------------

    [TestMethod]
    public void Legendre_LargeNumbers_DoNotThrow()
    {
        // 2^61 - 1 — простое Мерсенна
        BigInteger p = BigInteger.Pow(2, 61) - 1;
        BigInteger a = BigInteger.Pow(2, 100);

        int result = _service.Legendre(a, p);
        Assert.IsTrue(result == 1 || result == -1,
            $"Ожидалось ±1, получено {result}");
    }

    [TestMethod]
    public void Legendre_LargePerfectSquare_ReturnsOne()
    {
        BigInteger p = BigInteger.Pow(2, 61) - 1;
        BigInteger x = 12345678901234567;
        BigInteger a = x * x;

        Assert.AreEqual(1, _service.Legendre(a, p));
    }

    // ------------------------------------------------------------------
    // ЛЕЖАНДР — СОСТАВНОЕ p: ожидаем исключение
    // ------------------------------------------------------------------
    // Примечание: критерий Эйлера может случайно дать 1 или p-1 для составного p,
    // поэтому для надёжности выбираем p, где он точно даёт «мусор».
    // p = 9: a=2, 2^4 = 16 ≡ 7 mod 9 — не 1 и не 8 → исключение.
    // ------------------------------------------------------------------

    [TestMethod]
    public void Legendre_CompositeModulus_Throws()
    {
        Assert.Throws<InvalidOperationException>(
            () => _service.Legendre(2, 9));
    }

    // ------------------------------------------------------------------
    // ЯКОБИ — ВАЛИДАЦИЯ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0)]
    [DataRow(-1)]
    [DataRow(2)]
    [DataRow(4)]
    [DataRow(10)]
    public void Jacobi_InvalidModulus_Throws(int n)
    {
        Assert.Throws<ArgumentException>(
            () => _service.Jacobi(5, n));
    }

    // ------------------------------------------------------------------
    // ЯКОБИ — СРАВНЕНИЕ С НЕЗАВИСИМОЙ РЕКУРСИВНОЙ РЕАЛИЗАЦИЕЙ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(1)]
    [DataRow(3)]
    [DataRow(5)]
    [DataRow(7)]
    [DataRow(9)]
    [DataRow(11)]
    [DataRow(15)]
    [DataRow(21)]
    [DataRow(45)]
    [DataRow(99)]
    [DataRow(101)]
    public void Jacobi_MatchesRecursiveReference(int n)
    {
        for (int a = -2 * n; a <= 2 * n; a++)
        {
            int expected = ReferenceImplementations.JacobiRecursive(a, n);
            int actual = _service.Jacobi(a, n);
            Assert.AreEqual(expected, actual,
                $"Якоби ({a}/{n}): ожидалось {expected}, получено {actual}");
        }
    }

    // ------------------------------------------------------------------
    // ЯКОБИ — СВОЙСТВА
    // ------------------------------------------------------------------

    [TestMethod]
    public void Jacobi_GcdGreaterThanOne_ReturnsZero()
    {
        // gcd(6, 9) = 3 > 1 → (6/9) = 0
        Assert.AreEqual(0, _service.Jacobi(6, 9));
        // gcd(10, 15) = 5 > 1 → (10/15) = 0
        Assert.AreEqual(0, _service.Jacobi(10, 15));
        // gcd(14, 21) = 7 > 1 → (14/21) = 0
        Assert.AreEqual(0, _service.Jacobi(14, 21));
    }

    [TestMethod]
    public void Jacobi_CoprimeOddModulus_ReturnsPlusMinusOne()
    {
        for (int n = 3; n < 100; n += 2)
        {
            for (int a = 1; a < n; a++)
            {
                if (BigInteger.GreatestCommonDivisor(a, n) != 1)
                    continue;

                int j = _service.Jacobi(a, n);
                Assert.IsTrue(j == 1 || j == -1,
                    $"({a}/{n}) = {j}, ожидалось ±1");
            }
        }
    }

    [TestMethod]
    public void Jacobi_ForPrimeModulus_EqualsLegendre()
    {
        foreach (int p in ReferenceImplementations.SmallPrimes)
        {
            for (int a = 0; a < p; a++)
            {
                int jacobi = _service.Jacobi(a, p);
                int legendre = _service.Legendre(a, p);
                Assert.AreEqual(legendre, jacobi,
                    $"Для простого p={p} Якоби({a}) должен совпадать с Лежандром");
            }
        }
    }

    [TestMethod]
    public void Jacobi_LargeNumbers_DoNotThrow()
    {
        BigInteger n = BigInteger.Pow(3, 100);
        BigInteger a = BigInteger.Pow(7, 50);
        int j = _service.Jacobi(a, n);
        Assert.IsTrue(j == 1 || j == -1 || j == 0);
    }
}