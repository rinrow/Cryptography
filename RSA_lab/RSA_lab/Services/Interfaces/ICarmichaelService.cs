using System.Numerics;

namespace RSA_lab.Services.Interfaces;

public interface ICarmichaelService
{
    /// <summary>
    /// λ(n) через каноническое разложение n = ∏ p_i^a_i:
    /// λ(n) = lcm(λ(p_1^a_1), …, λ(p_k^a_k)),
    /// где λ(p^a) = φ(p^a) для нечётного p,
    ///     λ(2) = 1, λ(4) = 2, λ(2^a) = 2^(a-2) при a >= 3.
    /// Требует n >= 1. Для n = 1 возвращает 1 (по соглашению).
    /// </summary>
    BigInteger Compute(BigInteger n);
}