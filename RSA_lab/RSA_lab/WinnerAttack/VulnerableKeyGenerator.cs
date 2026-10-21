using System.Numerics;
using RSA_lab.Core;
using RSA_lab.PrimalityTests;
using RSA_lab.RSA.Models;
using RSA_lab.Services.Implementations;
using RSA_lab.Services.Interfaces;
using RSA_lab.WienerAttack.Interfaces;
using RSA_lab.WienerAttack.Models;

namespace RSA_lab.WienerAttack;

/// <summary>
/// Генератор ключей RSA, уязвимых к атаке Винера.
///
/// Подход (как на лекции):
///   1) генерируем простые p, q заданной битовой длины;
///   2) n = p·q, φ = (p−1)(q−1);
///   3) выбираем МАЛОЕ d (dBits бит) с gcd(d, φ) = 1;
///   4) e = d^(−1) mod φ (расширенный Евклид);
///   5) проверяем условие Винера: d < N^0.25 / 3.
///
/// Если d не удовлетворяет условию Винера (из-за слишком большого dBits
/// относительно bitLength) — перегенерируем d. Если не помогает — ошибка.
/// </summary>
public sealed class VulnerableKeyGenerator : IVulnerableKeyGenerator
{
    private readonly int _bitLength;          // битовая длина p, q
    private readonly int _dBits;              // битовая длина d (маленькая)
    private readonly IProbabilisticPrimalityTest _primalityTest;
    private readonly IGcdService _gcd;
    private readonly IModPowService _powMod;
    private readonly IQuadraticResidueService _qr;
    private readonly Random _rng = new();

    /// <summary>
    /// </summary>
    /// <param name="bitLength">Битовая длина p и q (N будет ~2*bitLength бит).</param>
    /// <param name="dBits">
    /// Битовая длина d. Должна быть достаточно мала, чтобы d &lt; N^0.25/3.
    /// Рекомендуется dBits &lt;= bitLength/2 - 2. По умолчанию bitLength/4.
    /// </param>
    /// <param name="testType">Тест простоты для генерации p, q.</param>
    /// <param name="minProbability">Минимальная вероятность простоты.</param>
    public VulnerableKeyGenerator(
        int bitLength,
        int? dBits = null,
        PrimalityTestType testType = PrimalityTestType.MillerRabin,
        double minProbability = 0.99)
    {
        if (bitLength < 16)
            throw new ArgumentOutOfRangeException(nameof(bitLength), bitLength,
                "bitLength должно быть >= 16.");

        _bitLength = bitLength;
        _dBits = dBits ?? (bitLength / 4);

        if (_dBits < 2)
            throw new ArgumentOutOfRangeException(nameof(dBits), _dBits,
                "dBits должно быть >= 2 (d >= 3).");
        if (_dBits >= bitLength / 2)
            throw new ArgumentOutOfRangeException(nameof(dBits), _dBits,
                "dBits должно быть < bitLength/2 (иначе d слишком велико для уязвимости).");
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(nameof(minProbability), minProbability,
                "minProbability должно быть в [0.5, 1).");

        _powMod = new ModPowService();
        _gcd = new GcdService();
        _qr = new QuadraticResidueService(_powMod);

        _primalityTest = testType switch
        {
            PrimalityTestType.Fermat => new FermatTest(_powMod, _gcd, _qr),
            PrimalityTestType.SolovayStrassen => new SolovayStrassenTest(_powMod, _gcd, _qr),
            PrimalityTestType.MillerRabin => new MillerRabinTest(_powMod, _gcd, _qr),
            _ => throw new InvalidOperationException($"Неизвестный тест простоты: {testType}.")
        };

        _minProbability = minProbability;
    }

    private readonly double _minProbability;

    public VulnerableKeyPair Generate()
    {
        while (true)
        {
            // 1) p, q — простые bitLength-битные
            //    p с префиксом 11, q с префиксом 10 — как в обычном генераторе RSA
            //    (защита от атаки Ферма; для Винера это не обязательно, но пусть будет).
            BigInteger p = GeneratePrime(topPrefix: 0b11);
            BigInteger q = GeneratePrime(topPrefix: 0b10);

            BigInteger n = p * q;
            BigInteger phi = (p - 1) * (q - 1);

            // 2) Выбираем МАЛОЕ d: dBits бит, gcd(d, φ) = 1, d >= 3
            // 3) e = d^(-1) mod φ
            for (int attempt = 0; attempt < 1000; attempt++)
            {
                BigInteger d = RandomSmallOdd(_dBits);
                if (d < 3) continue;

                if (!_gcd.Euclidean(d, phi).IsOne)
                    continue;

                // e = d^(-1) mod φ через расширенный Евклид
                var (g, x, _) = _gcd.ExtendedEuclidean(d, phi);
                if (!g.IsOne)
                    continue;   // уже проверено, но на всякий случай

                BigInteger e = BigIntegerMath.Mod(x, phi);
                if (e <= 1 || e >= phi)
                    continue;

                // 4) Проверка условия Винера: d < N^0.25 / 3
                if (!IsWienerVulnerable(d, n))
                    continue;   // d всё ещё слишком велико для этого N

                return new VulnerableKeyPair(
                    Public: new RsaPublicKey(e, n),
                    Private: new RsaPrivateKey(d, n),
                    P: p,
                    Q: q,
                    Phi: phi);
            }

            // Не нашли подходящего d для этих p, q — перегенерируем p, q.
            // (На практике не должно происходить: dBits < bitLength/2 гарантирует уязвимость.)
        }
    }

    // ------------------------------------------------------------------
    // Проверка условия Винера: d < N^0.25 / 3.
    // Эквивалентно 3*d < N^0.25  ⟺  81*d^4 < N  (возводим в 4-ю степень).
    // Работаем в BigInteger — без вычисления корня.
    // ------------------------------------------------------------------
    private static bool IsWienerVulnerable(BigInteger d, BigInteger n)
    {
        BigInteger left = 81 * d * d * d * d;   // 81 * d^4
        return left < n;
    }

    // ------------------------------------------------------------------
    // Генерация простого (как в RsaService.KeyGeneratorService)
    // ------------------------------------------------------------------
    private BigInteger GeneratePrime(int topPrefix)
    {
        while (true)
        {
            BigInteger candidate = RandomWithTopBits(_bitLength, topPrefix);
            if (candidate.IsEven) candidate += 1;

            var parameters = new PrimalityTestParameters(candidate, _minProbability);
            if (_primalityTest.Test(parameters).IsProbablePrime)
                return candidate;
        }
    }

    private BigInteger RandomWithTopBits(int bitLength, int topPrefix)
    {
        int lowBits = bitLength - 2;
        BigInteger low = RandomBigInteger(lowBits);
        BigInteger prefix = new BigInteger(topPrefix) << lowBits;
        return prefix | low;
    }

    /// <summary>Случайное нечётное число с ровно bits бит (старший бит = 1).</summary>
    private BigInteger RandomSmallOdd(int bits)
    {
        // Ставим старший бит, чтобы d имело ровно bits бит
        BigInteger highBit = BigInteger.One << (bits - 1);
        BigInteger low = RandomBigInteger(bits - 1);
        BigInteger d = highBit | low;
        if (d.IsEven) d += 1;   // нечётное (d должно быть нечётным для gcd(d, φ)=1 с чётным φ... не всегда, но почти всегда)
        return d;
    }

    private BigInteger RandomBigInteger(int bits)
    {
        if (bits <= 0) return BigInteger.Zero;

        int byteCount = (bits + 7) / 8;
        byte[] bytes = new byte[byteCount];
        _rng.NextBytes(bytes);

        int excess = byteCount * 8 - bits;
        if (excess > 0)
            bytes[^1] &= (byte)(0xFF >> excess);

        return new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
    }
}