using RSA_lab.RSA.Models;
using System.Numerics;

namespace RSA_lab.WienerAttack.Models;

/// <summary>
/// Подходящая дробь k/d, вычисленная в ходе атаки Винера,
/// с индексом (порядком) в разложении e/n в цепную дробь.
/// </summary>
public sealed record ContinuedFractionConvergent(
    int Index,
    BigInteger K,
    BigInteger D);

/// <summary>
/// Результат атаки Винера на открытый ключ RSA.
/// </summary>
public sealed record WienerAttackResult
{
    /// <summary>true, если атака нашла корректную пару (p, q) и d.</summary>
    public bool Success { get; init; }

    /// <summary>Найденная закрытая экспонента d (null, если атака не удалась).</summary>
    public BigInteger? D { get; init; }

    /// <summary>Значение φ(n), найденное в ходе атаки (null, если не удалось).</summary>
    public BigInteger? Phi { get; init; }

    /// <summary>Все подходящие дроби k/d, вычисленные в ходе атаки.</summary>
    public required IReadOnlyList<ContinuedFractionConvergent> Convergents { get; init; }
}



/// <summary>
/// Пара ключей RSA, уязвимая к атаке Винера (d мало относительно N).
/// Хранит также p, q и φ(n) — для верификации в тестах и демонстрации.
/// </summary>
public sealed record VulnerableKeyPair(
    RsaPublicKey Public,
    RsaPrivateKey Private,
    BigInteger P,
    BigInteger Q,
    BigInteger Phi);