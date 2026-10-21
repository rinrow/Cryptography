using RSA_lab.RSA.Models;
using RSA_lab.WienerAttack.Models;

namespace RSA_lab.WienerAttack.Interfaces;

/// <summary>
/// Компонентный функционал для выполнения атаки Винера на открытый ключ RSA.
/// </summary>
public interface IWienerAttackService
{
    /// <summary>
    /// Выполнить атаку Винера на открытый ключ (e, n).
    /// Возвращает найденную d, φ(n) и коллекцию подходящих дробей.
    /// Если атака не удалась — Success = false, D = null, Phi = null,
    /// но Convergents всё равно содержат все вычисленные дроби.
    /// </summary>
    WienerAttackResult Attack(RsaPublicKey publicKey);
}

/// <summary>
/// Генератор ключевых пар RSA, уязвимых к атаке Винера (d &lt; N^0.25 / 3).
/// </summary>
public interface IVulnerableKeyGenerator
{
    /// <summary>
    /// Сгенерировать уязвимую ключевую пару.
    /// </summary>
    VulnerableKeyPair Generate();
}