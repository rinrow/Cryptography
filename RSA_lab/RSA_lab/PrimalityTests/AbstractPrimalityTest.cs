using System.Numerics;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.PrimalityTests;

/// <summary>
/// Базовый абстрактный класс вероятностного теста простоты (поведенческий паттерн «Шаблонный метод»).
///
/// Шаблонный метод <see cref="Test"/> реализует общий каркас:
///   1) валидация параметров;
///   2) быстрые проверки (n &lt; 2, чётное, малые простые делители);
///   3) расчёт числа раундов k из MinProbability и PerRoundErrorProbability;
///   4) цикл раундов со случайным свидетелем a ∈ [2, n−2];
///   5) агрегация результата.
///
/// Точка кастомизации — <see cref="RunSingleRound"/>: одна итерация теста.
/// Hook <see cref="PerRoundErrorProbability"/> — вероятность «обмануть» тест на одном раунде
/// (по умолчанию 1/2; Миллер–Рабин переопределит на 1/4).
/// </summary>
public abstract class AbstractPrimalityTest : IProbabilisticPrimalityTest
{
    /// <summary>Верхняя граница для малых простых делителей в быстрой проверке.</summary>
    private const int SmallPrimesUpperBound = 1000;

    /// <summary>Малые простые числа для быстрой проверки (решето Эратосфена до SmallPrimesUpperBound).</summary>
    private static readonly int[] SmallPrimes = GenerateSmallPrimes(SmallPrimesUpperBound);

    protected Random _rng;

    protected readonly IModPowService PowMod;
    protected readonly IGcdService Gcd;
    protected readonly IQuadraticResidueService QuadraticResidue;

    public AbstractPrimalityTest(
        IModPowService powMod,
        IGcdService gcd,
        IQuadraticResidueService quadraticResidue,
        Random? rng = null)
    {
        PowMod = powMod ?? throw new ArgumentNullException(nameof(powMod));
        Gcd = gcd ?? throw new ArgumentNullException(nameof(gcd));
        QuadraticResidue = quadraticResidue ?? throw new ArgumentNullException(nameof(quadraticResidue));
        _rng = rng ?? new Random();
    }

    // ------------------------------------------------------------------
    // HOOK: вероятность ошибки на одном раунде.
    // По умолчанию 1/2 (Ферма, Соловей–Штрассен). Миллер–Рабин переопределит на 1/4.
    // ------------------------------------------------------------------
    protected virtual double PerRoundErrorProbability => 0.5;

    // ------------------------------------------------------------------
    // ТОЧКА КАСТОМИЗАЦИИ: одна итерация теста для свидетеля a.
    // Возвращает true, если раунд пройден (a не свидетель составности),
    // false — если a свидетель (n гарантированно составное).
    // ------------------------------------------------------------------
    /// <summary>
    /// Одна итерация теста. Возвращает true, если свидетель a «не разоблачил» n,
    /// false — если a доказывает составность n.
    /// Предусловие: n ≥ 5, n нечётное, gcd(a, n) = 1 (вызывающий код это гарантирует).
    /// </summary>
    protected abstract bool RunSingleRound(BigInteger n, BigInteger a);

    // ------------------------------------------------------------------
    // ШАБЛОННЫЙ МЕТОД
    // ------------------------------------------------------------------
    public PrimalityTestResult Test(PrimalityTestParameters parameters)
    {
        if (parameters is null)
            throw new ArgumentNullException(nameof(parameters));

        BigInteger n = parameters.Candidate;
        double minProbability = parameters.MinProbability;

        // 1) Быстрые проверки: n < 2 → составное (по определению простоты)
        if (n < 2)
            return Composite(n, roundsPerformed: 0);

        // 2) Быстрые проверки: чётное → составное
        if (n.IsEven)
            return n == 2
                ? Prime(n, roundsPerformed: 0, achievedProbability: 1.0)
                : Composite(n, roundsPerformed: 0);

        // 3) Быстрые проверки: малые простые делители
        foreach (int p in SmallPrimes)
        {
            if (n == p)
                return Prime(n, roundsPerformed: 0, achievedProbability: 1.0);
            if (n % p == 0)
                return Composite(n, roundsPerformed: 0);
        }

        // 4) Расчёт числа раундов k из MinProbability и PerRoundErrorProbability
        int rounds = ComputeRounds(minProbability);

        // 5) Цикл раундов со случайным свидетелем a ∈ [2, n-2]
        for (int i = 0; i < rounds; i++)
        {
            BigInteger a = RandomWitness(_rng, n);
            if (!RunSingleRound(n, a))
                return Composite(n, roundsPerformed: i + 1);
        }

        // 6) Все раунды пройдены — вероятно простое
        double achieved = 1.0 - Math.Pow(PerRoundErrorProbability, rounds);
        return Prime(n, rounds, achieved);
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы (шаблонный каркас)
    // ------------------------------------------------------------------

    /// <summary>
    /// Минимальное k ≥ 1 такое, что PerRoundErrorProbability^k ≤ 1 − minProbability.
    /// k = ceil( log(1 − minProbability) / log(PerRoundErrorProbability) ).
    /// Для minProbability = 0.5 и PerRoundErrorProbability = 0.5 → k = 1.
    /// </summary>
    protected int ComputeRounds(double minProbability)
    {
        // Первый раунд всегда нужен (даже при minProbability = 0.5).
        double target = 1.0 - minProbability;      // требуемая вероятность ошибки
        double perRound = PerRoundErrorProbability;

        // k = ceil( ln(target) / ln(perRound) )
        // ln(perRound) < 0 (perRound < 1), ln(target) <= 0 (target <= 0.5)
        // k = ceil( ln(target) / ln(perRound) )
        double k = Math.Ceiling(Math.Log(target) / Math.Log(perRound));

        // Число раундов — минимум 1, но не больше разумного предела (защита от переполнения).
        int kInt = (int)Math.Max(1, k);
        const int MaxRounds = 1000;
        return Math.Min(kInt, MaxRounds);
    }

    /// <summary>
    /// Случайный свидетель a ∈ [2, n−2], взаимно простой с n.
    /// Для n ≤ 4 этот метод не вызывается (n обработано быстрыми проверками).
    /// </summary>
    private BigInteger RandomWitness(Random rng, BigInteger n)
    {
        // n >= 5 (после быстрых проверок), n нечётное.
        // Границы: a ∈ [2, n-2]. Количество вариантов = n - 3.
        BigInteger range = n - 3;   // >= 2

        while (true)
        {
            BigInteger a = RandomInRange(rng, range) + 2;   // [2, n-2]
            if (Gcd.Euclidean(a, n).IsOne)
                return a;
            // Если gcd(a, n) > 1 — n составное, но мы это обнаружим в RunSingleRound
            // (например, для Ферма a^(n-1) mod n != 1). Однако для чистоты контракта
            // (gcd(a,n) = 1 — предусловие RunSingleRound) отбрасываем такие a и берём новое.
            // Вероятность попасть на такое a мала: (n - φ(n) - 1) / (n - 3).
        }
    }

    /// <summary>Случайное BigInteger в [0, range) для range > 0.</summary>
    private static BigInteger RandomInRange(Random rng, BigInteger range)
    {
        if (range <= 0)
            throw new ArgumentOutOfRangeException(nameof(range));

        int byteCount = range.GetByteCount(isUnsigned: true);
        byte[] bytes = new byte[byteCount];
        rng.NextBytes(bytes);

        // Маскируем старший байт, чтобы уменьшить отклонение (rejection sampling)
        BigInteger value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);

        // Простой rejection sampling для равномерности
        BigInteger limit = BigInteger.One << (byteCount * 8);
        BigInteger excess = limit % range;
        while (value >= limit - excess)
        {
            rng.NextBytes(bytes);
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        }

        return value % range;
    }

    private static PrimalityTestResult Composite(BigInteger n, int roundsPerformed)
        => new(n, isProbablePrime: false, roundsPerformed, achievedProbability: 0.0);

    private static PrimalityTestResult Prime(BigInteger n, int roundsPerformed, double achievedProbability)
        => new(n, isProbablePrime: true, roundsPerformed, achievedProbability);

    private static int[] GenerateSmallPrimes(int upperBound)
    {
        var sieve = new bool[upperBound + 1];
        Array.Fill(sieve, true);
        sieve[0] = sieve[1] = false;
        for (int i = 2; i * i <= upperBound; i++)
            if (sieve[i])
                for (int j = i * i; j <= upperBound; j += i)
                    sieve[j] = false;

        var primes = new List<int>();
        for (int i = 2; i <= upperBound; i++)
            if (sieve[i])
                primes.Add(i);
        return primes.ToArray();
    }
}