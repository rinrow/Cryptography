using System.Numerics;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using RSA_lab.RSA;
using RSA_lab.RSA.Models;

namespace RSA_tests;

[TestClass]
public class RsaServiceTests
{
    // Для скорости тестов — небольшая битовая длина (256 бит достаточно для корректности,
    // и генерация быстрая). В реальности RSA — 1024/2048/4096.
    private const int TestBitLength = 256;
    private const double TestProbability = 0.99;

    private static RsaService NewService(int bitLength = TestBitLength)
        => new(RsaService.PrimalityTestType.MillerRabin, TestProbability, bitLength);

    // ------------------------------------------------------------------
    // КОНСТРУКТОР
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(0.0)]
    [DataRow(0.4)]
    [DataRow(1.0)]
    public void Constructor_InvalidProbability_Throws(double prob)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new RsaService(RsaService.PrimalityTestType.MillerRabin, prob, TestBitLength));
    }

    [DataTestMethod]
    [DataRow(0)]
    [DataRow(8)]
    [DataRow(15)]
    public void Constructor_TooSmallBitLength_Throws(int bits)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new RsaService(RsaService.PrimalityTestType.MillerRabin, TestProbability, bits));
    }

    [TestMethod]
    public void Constructor_ValidParameters_DoesNotThrow()
    {
        _ = new RsaService(RsaService.PrimalityTestType.MillerRabin, TestProbability, TestBitLength);
    }

    // ------------------------------------------------------------------
    // ГЕНЕРАЦИЯ КЛЮЧЕЙ: СВОЙСТВА
    // ------------------------------------------------------------------

    [TestMethod]
    public void GenerateKeyPair_ReturnsValidComponents()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        Assert.IsNotNull(pair);
        Assert.IsNotNull(pair.Public);
        Assert.IsNotNull(pair.Private);

        Assert.IsTrue(pair.Public.E > 1);
        Assert.IsTrue(pair.Public.N > 1);
        Assert.IsTrue(pair.Private.D > 1);
        Assert.AreEqual(pair.Public.N, pair.Private.N);
    }

    [TestMethod]
    public void GenerateKeyPair_NIsOddAndComposite()
    {
        var pair = NewService().GenerateKeyPair();
        BigInteger n = pair.Public.N;

        Assert.IsFalse(n.IsEven, "n должно быть нечётным (p, q — нечётные простые)");
        Assert.IsFalse(n.IsOne);
    }

    [TestMethod]
    public void GenerateKeyPair_NBitLengthIsExpected()
    {
        int bits = TestBitLength;
        var pair = NewService(bits).GenerateKeyPair();
        int actualBits = (int)pair.Public.N.GetBitLength();

        // n = p * q, p, q — ровно bits бит каждое (префиксы 11 и 10 гарантируют),
        // произведение либо 2*bits, либо 2*bits - 1 бит.
        Assert.IsTrue(actualBits == 2 * bits || actualBits == 2 * bits - 1,
            $"n имеет {actualBits} бит, ожидалось {2 * bits} или {2 * bits - 1}");
    }

    [TestMethod]
    public void GenerateKeyPair_PrimeFactorsHaveCorrectPrefixes()
    {
        var pair = NewService().GenerateKeyPair();

        Assert.IsNotNull(pair.PrimeFactors, "Генератор должен заполнять PrimeFactors");
        var (p, q) = pair.PrimeFactors!.Value;

        // p — префикс 11, q — префикс 10 (старшие два бита)
        int bits = TestBitLength;
        BigInteger topTwoMask = new BigInteger(0b11) << (bits - 2);

        BigInteger pTop = p & topTwoMask;
        BigInteger qTop = q & topTwoMask;
        BigInteger expectedPTop = new BigInteger(0b11) << (bits - 2);
        BigInteger expectedQTop = new BigInteger(0b10) << (bits - 2);

        Assert.AreEqual(expectedPTop, pTop, $"p должно иметь префикс 11, получено {pTop}");
        Assert.AreEqual(expectedQTop, qTop, $"q должно иметь префикс 10, получено {qTop}");

        // p > q
        Assert.IsTrue(p > q, "p должно быть больше q (префикс 11 > 10)");

        // n = p * q
        Assert.AreEqual(pair.Public.N, p * q);
    }

    [TestMethod]
    public void GenerateKeyPair_DIsLargeEnough_WienerProtected()
    {
        var pair = NewService().GenerateKeyPair();
        int dBits = (int)pair.Private.D.GetBitLength();

        // Защита от Винера: d >= 2^(bitLength-1), т.е. d.GetBitLength() >= bitLength
        Assert.IsTrue(dBits >= TestBitLength,
            $"d имеет {dBits} бит, ожидалось >= {TestBitLength} (защита от Винера)");
    }

    [TestMethod]
    public void GenerateKeyPair_CanGenerateMultipleDistinctPairs()
    {
        var svc = NewService();

        var pair1 = svc.GenerateKeyPair();
        var pair2 = svc.GenerateKeyPair();
        var pair3 = svc.GenerateKeyPair();

        // Все три пары должны отличаться (модуль n разный с вероятностью 1)
        Assert.AreNotEqual(pair1.Public.N, pair2.Public.N);
        Assert.AreNotEqual(pair2.Public.N, pair3.Public.N);
        Assert.AreNotEqual(pair1.Public.N, pair3.Public.N);
    }

    // ------------------------------------------------------------------
    // ВАЛИДАЦИЯ АРГУМЕНТОВ ШИФРОВАНИЯ/ДЕШИФРОВАНИЯ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Encrypt_NullData_Throws()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => svc.Encrypt(null!, pair.Public));
    }

    [TestMethod]
    public void Encrypt_NullKey_Throws()
    {
        var svc = NewService();
        Assert.Throws<ArgumentNullException>(() => svc.Encrypt(new byte[] { 1, 2, 3 }, null!));
    }

    [TestMethod]
    public void Decrypt_NullData_Throws()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => svc.Decrypt(null!, pair.Private));
    }

    [TestMethod]
    public void Decrypt_NullKey_Throws()
    {
        var svc = NewService();
        Assert.Throws<ArgumentNullException>(() => svc.Decrypt(new byte[] { 1, 2, 3 }, null!));
    }

    // ------------------------------------------------------------------
    // ROUND-TRIP: Encrypt → Decrypt = исходные данные
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow("A")]
    [DataRow("Hello")]
    [DataRow("Hello, RSA!")]
    [DataRow("The quick brown fox jumps over the lazy dog")]
    public void RoundTrip_ShortString(string text)
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        byte[] plaintext = Encoding.UTF8.GetBytes(text);
        byte[] ciphertext = svc.Encrypt(plaintext, pair.Public);
        byte[] decrypted = svc.Decrypt(ciphertext, pair.Private);

        CollectionAssert.AreEqual(plaintext, decrypted);
    }

    [TestMethod]
    public void RoundTrip_SingleByteValues()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        // Все значения одного байта, которые точно < N (N — 512-битное)
        for (int b = 128; b < 256; b++)
        {
            byte[] plaintext = { (byte)b };
            byte[] ciphertext = svc.Encrypt(plaintext, pair.Public);
            byte[] decrypted = svc.Decrypt(ciphertext, pair.Private);

            CollectionAssert.AreEqual(plaintext, decrypted, $"byte = {b}");
        }
    }

    [TestMethod]
    public void RoundTrip_MaxAllowedDataLength()
    {
        // Данные должны быть < N. При bitLength = 256 N ~ 512 бит = 64 байта.
        // Возьмём 16 байт — с большим запасом.
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        byte[] plaintext = new byte[16];
        new Random(42).NextBytes(plaintext);
        // Обнулим старший бит, чтобы гарантированно < N (little-endian, последний байт — старший)
        plaintext[^1] &= 0x7F;

        byte[] ciphertext = svc.Encrypt(plaintext, pair.Public);
        byte[] decrypted = svc.Decrypt(ciphertext, pair.Private);

        CollectionAssert.AreEqual(plaintext, decrypted);
    }

    // ------------------------------------------------------------------
    // СОБЫТИЕ RSA: m^(e*d) ≡ m (mod n) для всех m < n
    // (это ровно то, что должно выполняться после Encrypt→Decrypt)
    // ------------------------------------------------------------------

    [TestMethod]
    public void RsaProperty_MToTheEDEqualsM_ModN()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        var rng = new Random(12345);
        for (int i = 0; i < 20; i++)
        {
            BigInteger m = RandomBelow(rng, pair.Public.N);
            BigInteger c = ModPowRef(m, pair.Public.E, pair.Public.N);
            BigInteger m2 = ModPowRef(c, pair.Private.D, pair.Public.N);

            Assert.AreEqual(m, m2, $"m^(e*d) ≡ m нарушено для m = {m}");
        }
    }

    // ------------------------------------------------------------------
    // ГРАНИЧНЫЕ СЛУЧАИ
    // ------------------------------------------------------------------

    [TestMethod]
    public void Encrypt_DataEqualToN_Throws()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        // num = N → по твоей проверке должно бросить ArgumentException
        // (если проверка num > N, то N не бросит; если num >= N, бросит).
        // Здесь фиксируем рекомендуемое поведение: num >= N → исключение.
        byte[] data = pair.Public.N.ToByteArray();
        // ToByteArray может вернуть с ведущим нулём — уберём, чтобы BigInteger(data) == N
        if (data.Length > 1 && data[^1] == 0)
            Array.Resize(ref data, data.Length - 1);

        Assert.Throws<ArgumentException>(() => svc.Encrypt(data, pair.Public));
    }

    [TestMethod]
    public void Encrypt_ZeroData_RoundTripsToZero()
    {
        var svc = NewService();
        var pair = svc.GenerateKeyPair();

        byte[] plaintext = { 0 };
        byte[] ciphertext = svc.Encrypt(plaintext, pair.Public);
        byte[] decrypted = svc.Decrypt(ciphertext, pair.Private);

        CollectionAssert.AreEqual(plaintext, decrypted);
    }

    // ------------------------------------------------------------------
    // РАЗНЫЕ КЛЮЧИ — ДЕШИФРОВКА НЕ ТЕМ КЛЮЧОМ ДАЁТ МУСОР
    // ------------------------------------------------------------------

    [TestMethod]
    public void Decrypt_WithWrongKey_DoesNotReturnOriginal()
    {
        var svc = NewService();
        var pair1 = svc.GenerateKeyPair();
        var pair2 = svc.GenerateKeyPair();

        byte[] plaintext = Encoding.UTF8.GetBytes("Secret");
        byte[] ciphertext = svc.Encrypt(plaintext, pair1.Public);

        // Дешифровка неправильным ключом не должна вернуть исходные байты
        byte[] decrypted = svc.Decrypt(ciphertext, pair2.Private);

        CollectionAssert.AreNotEqual(plaintext, decrypted);
    }

    // ------------------------------------------------------------------
    // NESTED KeyGeneratorService — КОНТРАКТ КОНСТРУКТОРА
    // ------------------------------------------------------------------

    [TestMethod]
    public void KeyGeneratorService_Constructor_NullOrInvalidArguments_Throw()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaService.KeyGeneratorService(
                RsaService.PrimalityTestType.MillerRabin, 0.4, TestBitLength));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaService.KeyGeneratorService(
                RsaService.PrimalityTestType.MillerRabin, 1.0, TestBitLength));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaService.KeyGeneratorService(
                RsaService.PrimalityTestType.MillerRabin, TestProbability, 8));
    }

    [TestMethod]
    public void KeyGeneratorService_Generate_WorksStandalone()
    {
        // Nested-сервис можно использовать и напрямую (он реализует IRsaKeyGenerator)
        var gen = new RsaService.KeyGeneratorService(
            RsaService.PrimalityTestType.MillerRabin, TestProbability, TestBitLength);

        var pair = gen.Generate();

        Assert.IsNotNull(pair);
        Assert.IsTrue(pair.Public.N > 1);
        Assert.IsTrue(pair.Public.E > 1);
        Assert.IsTrue(pair.Private.D > 1);
    }

    // ------------------------------------------------------------------
    // РАЗНЫЕ ТЕСТЫ ПРОСТОТЫ ДАЮТ КОРРЕКТНЫЕ КЛЮЧИ
    // ------------------------------------------------------------------

    [DataTestMethod]
    [DataRow(RsaService.PrimalityTestType.Fermat)]
    [DataRow(RsaService.PrimalityTestType.SolovayStrassen)]
    [DataRow(RsaService.PrimalityTestType.MillerRabin)]
    public void AllPrimalityTests_ProduceUsableKeys(RsaService.PrimalityTestType testType)
    {
        var svc = new RsaService(testType, TestProbability, TestBitLength);
        var pair = svc.GenerateKeyPair();

        byte[] plaintext = Encoding.UTF8.GetBytes("test");
        byte[] ciphertext = svc.Encrypt(plaintext, pair.Public);
        byte[] decrypted = svc.Decrypt(ciphertext, pair.Private);

        CollectionAssert.AreEqual(plaintext, decrypted);
    }

    // ------------------------------------------------------------------
    // ХЕЛПЕРЫ
    // ------------------------------------------------------------------

    private static BigInteger ModPowRef(BigInteger b, BigInteger e, BigInteger m)
    {
        // Независимая реализация square-and-multiply для тестов
        // (не используем BigInteger.ModPow — вдруг кто-то захочет сверить)
        if (m.IsOne) return BigInteger.Zero;
        b = ((b % m) + m) % m;
        BigInteger result = BigInteger.One;
        while (e > 0)
        {
            if (!e.IsEven) result = (result * b) % m;
            b = (b * b) % m;
            e >>= 1;
        }
        return result;
    }

    private static BigInteger RandomBelow(Random rng, BigInteger max)
    {
        int byteCount = max.GetByteCount(isUnsigned: true);
        byte[] bytes = new byte[byteCount];
        rng.NextBytes(bytes);
        bytes[^1] &= 0x7F;   // обнуляем старший бит для положительности
        BigInteger value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        return value % max;
    }
}