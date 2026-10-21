using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.RSA.Models;
using RSA_lab.Services.Implementations;
using RSA_lab.Services.Interfaces;
using RSA_lab.WienerAttack;
using RSA_lab.WienerAttack.Models;
using System.Numerics;

namespace RSA_tests;

[TestClass]
public class WienerAttackServiceTests
{
    private WienerAttackService _service = null!;

    [TestInitialize]
    public void Setup() => _service = new WienerAttackService();

    private static readonly IGcdService _gcd = new GcdService();

    private static RsaPublicKey BuildVulnerableKey(
        BigInteger p, BigInteger q, BigInteger d)
    {
        BigInteger n = p * q;
        BigInteger phi = (p - 1) * (q - 1);

        var (g, x, _) = _gcd.ExtendedEuclidean(d, phi);
        if (!g.IsOne)
            throw new InvalidOperationException($"gcd({d}, {phi}) != 1");
        BigInteger e = ((x % phi) + phi) % phi;

        return new RsaPublicKey(e, n);
    }

    // ------------------------------------------------------------------
    // КОНСТРУКТОР / ВАЛИДАЦИЯ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Attack_NullKey_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => _service.Attack(null!));
    }

    [DataTestMethod]
    [DataRow(0, 15)]
    [DataRow(1, 15)]
    [DataRow(5, 0)]
    [DataRow(5, 1)]
    public void Attack_InvalidKeyComponents_Throw(int e, int n)
    {
        Assert.Throws<ArgumentException>(() => _service.Attack(new RsaPublicKey(e, n)));
    }

    // ------------------------------------------------------------------
    // УЯЗВИМЫЕ КЛЮЧИ (малое d) — атака должна сработать
    // ------------------------------------------------------------------

    [TestMethod]
    public void Attack_ClassicExample_Wiener()
    {
        // Классический пример из статьи Винера: n = 90581, e = 17993, d = 5
        var key = new RsaPublicKey(17993, 90581);
        var result = _service.Attack(key);

        Assert.IsTrue(result.Success, "Атака должна сработать");
        Assert.AreEqual(new BigInteger(5), result.D);
        Assert.IsNotNull(result.Phi);

        // φ = (p-1)(q-1), где p*q = 90581
        // 90581 = 239 * 379 → φ = 238 * 378 = 89964
        Assert.AreEqual(new BigInteger(89964), result.Phi);
    }

    [TestMethod]
    public void Attack_SmallPrimesSmallD_Succeeds()
    {
        // p = 1009, q = 1013 (простые), d = 5
        BigInteger p = 1009, q = 1013, d = 5;
        var key = BuildVulnerableKey(p, q, d);
        var result = _service.Attack(key);

        Assert.IsTrue(result.Success);
        Assert.AreEqual(d, result.D);
        Assert.AreEqual((p - 1) * (q - 1), result.Phi);
    }

    [TestMethod]
    public void Attack_VariousSmallD_Succeed()
    {
        BigInteger p = 10007, q = 10009;
        foreach (BigInteger d in new BigInteger[] { 5, 7, 11, 13, 17 })
        {
            var key = BuildVulnerableKey(p, q, d);

            var result = _service.Attack(key);

            Assert.IsTrue(result.Success, $"d = {d} должно быть взломано");
            Assert.AreEqual(d, result.D, $"d = {d}");
        }
    }

    // ------------------------------------------------------------------
    // КОЛЛЕКЦИЯ ПОДХОДЯЩИХ ДРОБЕЙ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Attack_ReturnsConvergents()
    {
        var key = new RsaPublicKey(17993, 90581);
        var result = _service.Attack(key);

        Assert.IsNotNull(result.Convergents);
        Assert.IsTrue(result.Convergents.Count > 0, "Должны быть подходящие дроби");

        // Индексы последовательны
        for (int i = 0; i < result.Convergents.Count; i++)
            Assert.AreEqual(i, result.Convergents[i].Index);
    }

    [TestMethod]
    public void Attack_ConvergentsContainCorrectKAndD()
    {
        var key = new RsaPublicKey(17993, 90581);
        var result = _service.Attack(key);

        Assert.IsTrue(result.Success);

        // Среди подходящих дробей должна быть та, у которой D == 5
        // (не обязательно последняя — атака могла найти раньше).
        bool found = result.Convergents.Any(c => c.D == 5);
        Assert.IsTrue(found, "Среди подходящих дробей должно быть d = 5");
    }

    [TestMethod]
    public void Attack_EvenOnFailure_ReturnsConvergents()
    {
        // Неуязвимый ключ: большое d
        BigInteger p = 1000003, q = 1000033;
        BigInteger n = p * q;
        BigInteger phi = (p - 1) * (q - 1);
        BigInteger e = 65537;
        var key = new RsaPublicKey(e, n);

        var result = _service.Attack(key);

        Assert.IsFalse(result.Success);
        Assert.IsNull(result.D);
        Assert.IsNull(result.Phi);
        Assert.IsNotNull(result.Convergents);
        Assert.IsTrue(result.Convergents.Count > 0);
    }

    // ------------------------------------------------------------------
    // НЕУЯЗВИМЫЕ КЛЮЧИ (большое d) — атака не должна сработать
    // ------------------------------------------------------------------

    [TestMethod]
    public void Attack_LargeD_Fails()
    {
        BigInteger p = 1000003, q = 1000033;
        BigInteger n = p * q;
        BigInteger phi = (p - 1) * (q - 1);
        BigInteger e = 65537;
        var key = new RsaPublicKey(e, n);

        var result = _service.Attack(key);

        Assert.IsFalse(result.Success);
        Assert.IsNull(result.D);
        Assert.IsNull(result.Phi);
    }

    // ------------------------------------------------------------------
    // КРАЕВЫЕ СЛУЧАИ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Attack_ConvergentsAreActualConvergents()
    {
        // Проверяем, что подходящие дроби действительно приближают e/n:
        // |e/n - k/d| < 1/d² (теорема Лежандра для подходящих дробей).
        var key = new RsaPublicKey(17993, 90581);
        var result = _service.Attack(key);

        foreach (var c in result.Convergents)
        {
            if (c.D.IsZero) continue;
            // |e/n - k/d| = |e*d - k*n| / (n*d)
            BigInteger diff = BigInteger.Abs(key.E * c.D - c.K * key.N);
            // diff / (n * d) < 1/d²   ⟺   diff * d < n
            Assert.IsTrue(diff * c.D < key.N,
                $"Дробь {c.K}/{c.D} не является подходящей для {key.E}/{key.N}");
        }
    }
}