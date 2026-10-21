using RSA_lab.Core;
using RSA_lab.PrimalityTests;
using RSA_lab.RSA.Interfaces;
using RSA_lab.RSA.Models;
using RSA_lab.Services.Implementations;
using RSA_lab.Services.Interfaces;
using System.Numerics;

namespace RSA_lab.RSA;

/// <summary>
/// Объектный сервис шифрования/дешифрования RSA.
/// Содержит nested-сервис генерации ключей <see cref="KeyGeneratorService"/>.
///
/// Параметры генератора (тест простоты, минимальная вероятность, битовая длина)
/// делегируются из конструктора обёртки в конструктор nested-сервиса.
/// </summary>
public sealed class RsaService : IRsaService
{
    // ------------------------------------------------------------------
    // NESTED ENUM (по требованию задания — nested по отношению к RsaService)
    // ------------------------------------------------------------------
    /// <summary>Используемый вероятностный тест простоты.</summary>
    public enum PrimalityTestType
    {
        Fermat,
        SolovayStrassen,
        MillerRabin
    }

    private readonly IRsaKeyGenerator _keyGenerator;
    private readonly IModPowService _powMod;

    // ------------------------------------------------------------------
    // Конструктор обёртки — делегирует параметры в nested-сервис
    // ------------------------------------------------------------------
    public RsaService(
        PrimalityTestType testType,
        double minProbability,
        int bitLength)
    {
        if (bitLength < 16)
            throw new ArgumentOutOfRangeException(
                nameof(bitLength), bitLength,
                "Битовая длина должна быть >= 16 (для корректной генерации p, q и d).");

        _powMod = new ModPowService();
        _keyGenerator = new KeyGeneratorService(testType, minProbability, bitLength);
    }

    // ------------------------------------------------------------------
    // IRsaService: генерация ключей — делегирование nested-сервису
    // ------------------------------------------------------------------
    public RsaKeyPair GenerateKeyPair() => _keyGenerator.Generate();

    public byte[] Encrypt(byte[] data, RsaPublicKey publicKey)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        if (data.Length == 0) throw new ArgumentException("Данные не могут буть пустыми", nameof(data));
        if (publicKey is null) throw new ArgumentNullException(nameof(publicKey));

        var num = new BigInteger(data, isUnsigned:true);
        if (num >= publicKey.N) throw new ArgumentException("Ключ слишком мал, данные могут потеряться");
        
        var res = _powMod.PowMod(num, publicKey.E, publicKey.N);
        return res.ToByteArray(isUnsigned: true);
    }

    public byte[] Decrypt(byte[] data, RsaPrivateKey privateKey)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        if (data.Length == 0) throw new ArgumentException("Шифртекст не может быть пустым.", nameof(data));
        if (privateKey is null) throw new ArgumentNullException(nameof(privateKey));

        var num = new BigInteger(data, isUnsigned: true);
        if (num >= privateKey.N) throw new ArgumentException("Ключ слишком мал, данные могут потеряться");
        
        var res = _powMod.PowMod(num, privateKey.D, privateKey.N);
        return res.ToByteArray(isUnsigned:true);
    }


    // ==================================================================
    // NESTED-СЕРВИС ГЕНЕРАЦИИ КЛЮЧЕЙ
    // ==================================================================
    /// <summary>
    /// Nested-сервис генерации ключей RSA.
    ///
    /// Контракт конструктора: (PrimalityTestType testType, double minProbability, int bitLength).
    /// Параметры делегируются из конструктора RsaService.
    ///
    public sealed class KeyGeneratorService : IRsaKeyGenerator
    {
        /// <summary>Минимальный зазор |p - q| (в битах) для защиты от атаки Ферма.</summary>
        private readonly PrimalityTestType _testType;
        private readonly double _minProbability;
        private readonly int _bitLength;
        private readonly Random _rng = new();

        private readonly IModPowService _powMod;
        private readonly IGcdService _gcd;
        private readonly IQuadraticResidueService _qr;

        public KeyGeneratorService(
            PrimalityTestType testType,
            double minProbability,
            int bitLength)
        {
            if (minProbability < 0.5 || minProbability >= 1.0)
                throw new ArgumentOutOfRangeException(
                    nameof(minProbability), minProbability,
                    "Минимальная вероятность простоты должна быть в [0.5, 1).");
            if (bitLength < 16)
                throw new ArgumentOutOfRangeException(
                    nameof(bitLength), bitLength,
                    "Битовая длина должна быть >= 16.");

            _testType = testType;
            _minProbability = minProbability;
            _bitLength = bitLength;

            _powMod = new ModPowService();
            _gcd = new GcdService();
            _qr = new QuadraticResidueService(_powMod);
        }

        public RsaKeyPair Generate()
        {
            while (true)
            {
                // 1) p — bitLength-битное простое с префиксом "11"
                BigInteger p = GeneratePrime(topPrefix: 0b11);
                // 2) q — bitLength-битное простое с префиксом "10"
                BigInteger q = GeneratePrime(topPrefix: 0b10);

                BigInteger n = p * q;
                BigInteger phi = Lcm(p - 1, q - 1);

                // 4) e — bitLength-битное с префиксом "11" (большое e)
                while (true)
                {
                    BigInteger e = RandomBigInteger(_bitLength);
                    if (!_gcd.Euclidean(e, phi).IsOne)
                        continue;   // e взаимно просто с λ

                    // 5) d = e^(-1) mod λ
                    if (!TryModularInverse(e, phi, out BigInteger d))
                        continue;

                    // 6) Защита от атаки Винера: d > N^0.25 / 3
                    if (d > IntegerFourthRoot(n) / 3)
                    {
                        return new RsaKeyPair(
                            Public: new RsaPublicKey(e, n),
                            Private: new RsaPrivateKey(d, n),
                            PrimeFactors: (p, q));
                    }
                    // иначе — перегенерировать e (или выйти из цикла и перегенерировать p, q;
                    // на практике достаточно перегенерировать e)
                }
            }
        }

        private BigInteger GeneratePrime(int topPrefix)
        {
            var test = CreatePrimalityTest();

            while (true)
            {
                BigInteger candidate = RandomWithTopBits(_bitLength, topPrefix);
                if (candidate.IsEven) candidate += 1;   // простые > 2 нечётны

                var parameters = new PrimalityTestParameters(candidate, _minProbability);
                if (test.Test(parameters).IsProbablePrime)
                    return candidate;
            }
        }

        private IProbabilisticPrimalityTest CreatePrimalityTest()
        {
            return _testType switch
            {
                PrimalityTestType.Fermat => new FermatTest(_powMod, _gcd, _qr),
                PrimalityTestType.SolovayStrassen => new SolovayStrassenTest(_powMod, _gcd, _qr),
                PrimalityTestType.MillerRabin => new MillerRabinTest(_powMod, _gcd, _qr),
                _ => throw new InvalidOperationException($"Неизвестный тест простоты: {_testType}.")
            };
        }

        private BigInteger RandomWithTopBits(int bitLength, int topPrefix)
        {
            int lowBits = bitLength - 2;
            BigInteger low = RandomBigInteger(lowBits);
            BigInteger prefix = new BigInteger(topPrefix) << lowBits;
            return prefix | low;
        }

        private BigInteger RandomBigInteger(int bits)
        {
            int byteCount = (bits + 7) / 8;
            byte[] bytes = new byte[byteCount];
            _rng.NextBytes(bytes);

            int excess = byteCount * 8 - bits;
            if (excess > 0)
                bytes[^1] &= (byte)(0xFF >> excess);

            return new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        }

        private BigInteger Lcm(BigInteger a, BigInteger b)
        {
            if (a.IsZero || b.IsZero) return BigInteger.Zero;
            BigInteger g = _gcd.Euclidean(a, b);
            return BigInteger.Abs(a / g * b);
        }

        public bool TryModularInverse(BigInteger a, BigInteger m, out BigInteger inverse)
        {
            var (g, x, _) = _gcd.ExtendedEuclidean(a, m);
            if (!g.IsOne)
            {
                inverse = BigInteger.Zero;
                return false;
            }
            inverse = BigIntegerMath.Mod(x, m);
            return true;
        }

        /// <summary>
        /// Целочисленный корень 4-й степени (floor). N^(1/4) с запасом вниз.
        /// Используется для проверки Винера: d > N^0.25 / 3.
        /// </summary>
        private static BigInteger IntegerFourthRoot(BigInteger n)
        {
            if (n <= 1) return n;

            // Грубая оценка: 2^(ceil(bitLength/4))
            int bits = (int)n.GetBitLength();
            BigInteger guess = BigInteger.One << ((bits + 3) / 4);

            // Newton для 4-го корня: x_{k+1} = (3x + n/x^3) / 4
            BigInteger prev;
            do
            {
                prev = guess;
                guess = (3 * prev + n / (prev * prev * prev)) >> 2;
            } while (guess < prev);

            // Теперь guess — верхняя оценка; спускаемся до floor(n^(1/4))
            while (guess * guess * guess * guess > n)
                guess -= 1;

            return guess;
        }
    }
}