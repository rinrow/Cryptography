using System.Numerics;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.WienerAttack;

namespace RSA_tests;

[TestClass]
public class VulnerableKeyGeneratorTests
{
    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0)]
    [DataRow(8)]
    [DataRow(15)]
    public void Constructor_TooSmallBitLength_Throws(int bitLength)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new VulnerableKeyGenerator(bitLength));
    }

    [TestMethod]
    public void Constructor_DBitsTooSmall_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new VulnerableKeyGenerator(bitLength: 64, dBits: 1));
    }

    [TestMethod]
    public void Constructor_DBitsTooLarge_Throws()
    {
        // dBits >= bitLength/2 → слишком большое d, ключ не будет уязвим
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new VulnerableKeyGenerator(bitLength: 64, dBits: 32));
    }

    [TestMethod]
    public void Constructor_DefaultDBits_IsQuarterOfBitLength()
    {
        // По умолчанию dBits = bitLength/4; конструктор не должен падать
        _ = new VulnerableKeyGenerator(bitLength: 64);
        _ = new VulnerableKeyGenerator(bitLength: 128);
        _ = new VulnerableKeyGenerator(bitLength: 256);
    }

    // ------------------------------------------------------------------
    // ГЕНЕРАЦИЯ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Generate_ReturnsValidKeyPair()
    {
        var gen = new VulnerableKeyGenerator(bitLength: 64);
        var pair = gen.Generate();

        Assert.IsNotNull(pair);
        Assert.IsTrue(pair.Public.E > 1);
        Assert.IsTrue(pair.Public.N > 1);
        Assert.IsTrue(pair.Private.D > 1);
        Assert.AreEqual(pair.Public.N, pair.Private.N);
    }

    [TestMethod]
    public void Generate_PAndQAreCorrect()
    {
        var gen = new VulnerableKeyGenerator(bitLength: 64);
        var pair = gen.Generate();

        Assert.AreEqual(pair.Public.N, pair.P * pair.Q);
        Assert.AreEqual((pair.P - 1) * (pair.Q - 1), pair.Phi);
    }

    [TestMethod]
    public void Generate_EDConsistent()
    {
        // e*d ≡ 1 (mod φ)
        var gen = new VulnerableKeyGenerator(bitLength: 64);
        var pair = gen.Generate();

        BigInteger product = pair.Public.E * pair.Private.D;
        Assert.AreEqual(BigInteger.One, product % pair.Phi);
    }

    // ------------------------------------------------------------------
    // УЯЗВИМОСТЬ (главное свойство)
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(32)]
    [DataRow(64)]
    [DataRow(128)]
    public void Generate_DIsLessThanWienerThreshold(int bitLength)
    {
        var gen = new VulnerableKeyGenerator(bitLength);
        var pair = gen.Generate();

        BigInteger d = pair.Private.D;
        BigInteger n = pair.Public.N;

        // Условие Винера: d < N^0.25 / 3, эквивалентно 81*d^4 < N
        BigInteger left = 81 * d * d * d * d;
        Assert.IsTrue(left < n,
            $"d = {d} не уязвимо для N = {n} (81*d^4 = {left} >= {n})");
    }

    [TestMethod]
    public void Generate_DIsSmall()
    {
        // d имеет не больше dBits бит (по умолчанию bitLength/4)
        int bitLength = 64;
        int dBits = bitLength / 4;
        var gen = new VulnerableKeyGenerator(bitLength);
        var pair = gen.Generate();

        int actualDBits = (int)pair.Private.D.GetBitLength();
        Assert.IsTrue(actualDBits <= dBits,
            $"d имеет {actualDBits} бит, ожидалось <= {dBits}");
    }

    // ------------------------------------------------------------------
    // АТАКА ВИНЕРА ДОЛЖНА ВЗЛОМАТЬ СГЕНЕРИРОВАННЫЙ КЛЮЧ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(32)]
    [DataRow(64)]
    [DataRow(128)]
    public void GeneratedKey_IsBrokenByWienerAttack(int bitLength)
    {
        var gen = new VulnerableKeyGenerator(bitLength);
        var pair = gen.Generate();

        var attack = new WienerAttackService();
        var result = attack.Attack(pair.Public);

        Assert.IsTrue(result.Success,
            $"Атака Винера должна взломать сгенерированный ключ (bitLength = {bitLength})");
        Assert.AreEqual(pair.Private.D, result.D);
        Assert.AreEqual(pair.Phi, result.Phi);
    }

    // ------------------------------------------------------------------
    // МНОГОКРАТНАЯ ГЕНЕРАЦИЯ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Generate_MultiplePairs_AllVulnerable()
    {
        var gen = new VulnerableKeyGenerator(bitLength: 64);
        var attack = new WienerAttackService();

        for (int i = 0; i < 5; i++)
        {
            var pair = gen.Generate();

            BigInteger left = 81 * pair.Private.D * pair.Private.D * pair.Private.D * pair.Private.D;
            Assert.IsTrue(left < pair.Public.N, $"Итерация {i}: d не уязвимо");

            var result = attack.Attack(pair.Public);
            Assert.IsTrue(result.Success, $"Итерация {i}: атака не сработала");
        }
    }

    [TestMethod]
    public void Generate_DifferentPairs_AreDistinct()
    {
        var gen = new VulnerableKeyGenerator(bitLength: 64);

        var pair1 = gen.Generate();
        var pair2 = gen.Generate();

        Assert.AreNotEqual(pair1.Public.N, pair2.Public.N,
            "Два вызова Generate должны давать разные n");
    }
}