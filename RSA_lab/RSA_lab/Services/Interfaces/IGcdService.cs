using System.Numerics;

namespace RSA_lab.Services.Interfaces;

/// <summary>
/// Stateless-компонент для вычисления НОД тремя алгоритмами и решения соотношения Безу.
/// Все методы возвращают неотрицательный НОД.
/// </summary>
public interface IGcdService
{
    /// <summary>НОД через классический алгоритм Евклида (деление с остатком).</summary>
    BigInteger Euclidean(BigInteger a, BigInteger b);

    /// <summary>
    /// Расширенный алгоритм Евклида: возвращает (g, x, y), где g = gcd(a, b) >= 0
    /// и a*x + b*y = g.
    /// Особый случай a = b = 0: возвращает (0, 0, 0) — коэффициенты Безу не определены.
    /// </summary>
    (BigInteger G, BigInteger X, BigInteger Y) ExtendedEuclidean(BigInteger a, BigInteger b);

    /// <summary>НОД через бинарный алгоритм Евклида (алгоритм Штейна, без деления).</summary>
    BigInteger BinaryEuclidean(BigInteger a, BigInteger b);
}