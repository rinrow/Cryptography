using System.Numerics;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.Services.Implementations;

namespace RSA_tests;

[TestClass]
public class CarmichaelServiceTests
{
    private CarmichaelService _service = null!;
    private EulerPhiService _phi = null!;

    [TestInitialize]
    public void Setup()
    {
        var gcd = new GcdService();
        _service = new CarmichaelService(gcd);
        _phi = new EulerPhiService(gcd);
    }

    // ------------------------------------------------------------------
    // ЭТАЛОН: наивный поиск показателя — перебор m от 1, проверка a^m ≡ 1 (mod n)
    // для всех a, взаимно простых с n. Работает для маленьких n.
    // ------------------------------------------------------------------

    private static BigInteger LambdaByNaiveSearch(BigInteger n)
    {
        if (n < 1) throw new ArgumentException();
        if (n.IsOne) return BigInteger.One;

        // Собираем все a, взаимно простые с n
        var coprime = new List<BigInteger>();
        for (BigInteger a = 1; a < n; a++)
        {
            if (BigInteger.GreatestCommonDivisor(a, n).IsOne)
                coprime.Add(a);
        }

        // Ищем минимальное m >= 1: a^m ≡ 1 (mod n) для всех a
        // Достаточно проверить m до φ(n) — по теореме Эйлера-Кармайкла λ | φ.
        // Но проще ограничиться φ(n).
        BigInteger limit = n;   // заведомо больше φ(n)
        for (BigInteger m = BigInteger.One; m <= limit; m++)
        {
            bool all = true;
            foreach (var a in coprime)
            {
                if (BigInteger.ModPow(a, m, n) != 1)
                {
                    all = false;
                    break;
                }
            }
            if (all)
                return m;
        }
        throw new InvalidOperationException($"Не нашли λ({n})");
    }

    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [TestMethod]
    public void Constructor_NullGcd_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new CarmichaelService(null!));
    }

    // ------------------------------------------------------------------
    // ВАЛИДАЦИЯ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0)]
    [DataRow(-1)]
    [DataRow(-100)]
    public void InvalidN_Throws(int n)
    {
        Assert.Throws<ArgumentException>(() => _service.Compute(n));
    }

    // ------------------------------------------------------------------
    // ИЗВЕСТНЫЕ ЗНАЧЕНИЯ
    // ------------------------------------------------------------------

    [DataTestMethod]
    // n = 1: соглашение λ(1) = 1
    [DataRow(1, 1)]
    // Простые: λ(p) = p - 1
    [DataRow(2, 1)]
    [DataRow(3, 2)]
    [DataRow(5, 4)]
    [DataRow(7, 6)]
    [DataRow(11, 10)]
    [DataRow(13, 12)]
    [DataRow(17, 16)]
    [DataRow(97, 96)]
    // Степени 2: λ(2)=1, λ(4)=2, λ(8)=2, λ(16)=4, λ(32)=8, λ(64)=16
    [DataRow(2, 1)]
    [DataRow(4, 2)]
    [DataRow(8, 2)]
    [DataRow(16, 4)]
    [DataRow(32, 8)]
    [DataRow(64, 16)]
    [DataRow(256, 64)]
    // Нечётные степени простых: λ(p^a) = φ(p^a)
    [DataRow(9, 6)]      // 3^2, φ = 6
    [DataRow(27, 18)]    // 3^3, φ = 18
    [DataRow(25, 20)]    // 5^2, φ = 20
    // Составные
    [DataRow(6, 2)]      // lcm(1, 2) = 2
    [DataRow(10, 4)]     // lcm(1, 4) = 4
    [DataRow(12, 2)]     // 2^2*3 → lcm(2, 2) = 2
    [DataRow(15, 4)]     // 3*5 → lcm(2, 4) = 4
    [DataRow(20, 4)]     // 2^2*5 → lcm(2, 4) = 4
    [DataRow(24, 2)]     // 2^3*3 → lcm(2, 2) = 2
    [DataRow(30, 4)]     // 2*3*5 → lcm(1, 2, 4) = 4
    [DataRow(36, 6)]     // 2^2*3^2 → lcm(2, 6) = 6
    [DataRow(100, 20)]   // 2^2*5^2 → lcm(2, 20) = 20
    public void KnownValues(int n, int expected)
    {
        Assert.AreEqual((BigInteger)expected, _service.Compute(n), $"λ({n})");
    }

    // ------------------------------------------------------------------
    // СРАВНЕНИЕ С НЕЗАВИСИМЫМ ЭТАЛОНОМ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Compute_MatchesNaiveSearch_ForSmallN()
    {
        // Naive-поиск квадратичный, ограничимся n <= 100
        for (int n = 1; n <= 100; n++)
        {
            BigInteger expected = LambdaByNaiveSearch(n);
            BigInteger actual = _service.Compute(n);
            Assert.AreEqual(expected, actual, $"λ({n})");
        }
    }

    // ------------------------------------------------------------------
    // СВОЙСТВА λ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Lambda_DividesPhi()
    {
        // λ(n) | φ(n) для всех n
        for (int n = 1; n <= 200; n++)
        {
            BigInteger lambda = _service.Compute(n);
            BigInteger phi = _phi.ByCanonicalFactorization(n);
            Assert.AreEqual(BigInteger.Zero, phi % lambda,
                $"λ({n}) = {lambda} не делит φ({n}) = {phi}");
        }
    }

    [TestMethod]
    public void Lambda_OfPrime_IsPminusOne()
    {
        int[] primes = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 97, 101 };
        foreach (int p in primes)
        {
            Assert.AreEqual((BigInteger)(p - 1), _service.Compute(p), $"λ({p})");
        }
    }

    [TestMethod]
    public void Lambda_OfOddPrimePower_EqualsPhi()
    {
        // Для нечётных p: λ(p^a) = φ(p^a)
        (int p, int a)[] cases = { (3, 1), (3, 2), (3, 5), (5, 2), (5, 3), (7, 2), (11, 2) };
        foreach (var (p, a) in cases)
        {
            BigInteger n = BigInteger.Pow(p, a);
            Assert.AreEqual(_phi.ByCanonicalFactorization(n), _service.Compute(n),
                $"λ({p}^{a}) != φ({p}^{a})");
        }
    }

    [TestMethod]
    public void Lambda_OfPowerOfTwo_SpecialCases()
    {
        Assert.AreEqual(BigInteger.One, _service.Compute(2));      // λ(2) = 1
        Assert.AreEqual(new BigInteger(2), _service.Compute(4));   // λ(4) = 2
        // a >= 3: λ(2^a) = 2^(a-2)
        for (int a = 3; a <= 20; a++)
        {
            BigInteger n = BigInteger.Pow(2, a);
            BigInteger expected = BigInteger.Pow(2, a - 2);
            Assert.AreEqual(expected, _service.Compute(n), $"λ(2^{a})");
        }
    }

    [TestMethod]
    public void Lambda_IsLcmOfPrimePowers()
    {
        // Свойство: λ(lcm(a,b)) = lcm(λ(a), λ(b)) — вообще для любых a, b.
        // Проверяем для пар взаимно простых — самый показательный случай.
        (int a, int b)[] cases = { (3, 4), (5, 7), (8, 9), (11, 13), (7, 16), (25, 27) };
        foreach (var (a, b) in cases)
        {
            BigInteger lambdaA = _service.Compute(a);
            BigInteger lambdaB = _service.Compute(b);
            BigInteger expected = Lcm(lambdaA, lambdaB);
            BigInteger actual = _service.Compute((BigInteger)a * b);
            Assert.AreEqual(expected, actual, $"λ(lcm({a},{b}))");
        }
    }

    [TestMethod]
    public void Lambda_IsMinimalExponent_ForSmallN()
    {
        // Прямая проверка свойства: a^λ(n) ≡ 1 (mod n) для всех a, взаимно простых с n,
        // и λ(n) минимально. Минимальность проверена в тесте против naive-search,
        // здесь — только свойство "a^λ ≡ 1".
        for (int n = 1; n <= 100; n++)
        {
            BigInteger lambda = _service.Compute(n);
            for (int a = 1; a < n; a++)
            {
                if (BigInteger.GreatestCommonDivisor(a, n) != 1)
                    continue;

                BigInteger residue = BigInteger.ModPow(a, lambda, n);
                Assert.AreEqual(BigInteger.One, residue,
                    $"{a}^λ({n}) = {a}^{lambda} mod {n} != 1");
            }
        }
    }

    // ------------------------------------------------------------------
    // БОЛЬШИЕ ЧИСЛА
    // ------------------------------------------------------------------

    [TestMethod]
    public void Lambda_LargePowerOfTwo()
    {
        // λ(2^100) = 2^98
        BigInteger n = BigInteger.Pow(2, 100);
        Assert.AreEqual(BigInteger.Pow(2, 98), _service.Compute(n));
    }

    // ------------------------------------------------------------------
    // ХЕЛПЕР
    // ------------------------------------------------------------------

    private static BigInteger Lcm(BigInteger a, BigInteger b)
    {
        BigInteger g = BigInteger.GreatestCommonDivisor(a, b);
        return a / g * b;
    }
}