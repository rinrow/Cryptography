using System.Numerics;

namespace RSA_lab.Services.Interfaces;

public interface IEulerPhiService
{
    /// <summary>
    /// φ(n) по определению: количество k в [1, n], для которых gcd(k, n) = 1.
    /// Прямой перебор. Сложность O(n log n). Для маленьких n — эталон.
    /// </summary>
    BigInteger ByDefinition(BigInteger n);

    /// <summary>
    /// φ(n) через каноническое разложение n = ∏ p_i^a_i:
    /// φ(n) = ∏ p_i^(a_i-1) * (p_i - 1).
    /// Требует факторизации (пробное деление до sqrt(n)).
    /// </summary>
    BigInteger ByCanonicalFactorization(BigInteger n);

    /// <summary>
    /// φ(n) через дискретное преобразование Фурье:
    /// φ(n) = Σ_{k=1..n} gcd(k, n) * cos(2πk/n).
    /// Результат — целое; внутри — округление из-за вещественной арифметики.
    /// Ограничение: n &lt;= 10^4 (иначе численная неустойчивость).
    /// </summary>
    BigInteger ByDftFormula(BigInteger n);
}