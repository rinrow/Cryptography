using System.Numerics;
using RSA_lab.Core;
using RSA_lab.Services.Interfaces;

namespace RSA_lab.Services.Implementations;

/// <summary>
/// Stateless-реализация трёх алгоритмов НОД.
/// </summary>
public sealed class GcdService : IGcdService
{
    // ------------------------------------------------------------------
    // Классический Евклид
    // ------------------------------------------------------------------
    public BigInteger Euclidean(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        while (!b.IsZero)
        {
            BigInteger r = BigIntegerMath.Mod(a, b);   // гарантируем 0 <= r < b
            a = b;
            b = r;
        }
        return a;
    }

    // ------------------------------------------------------------------
    // Расширенный Евклид
    // ------------------------------------------------------------------
    public (BigInteger G, BigInteger X, BigInteger Y) ExtendedEuclidean(BigInteger a, BigInteger b)
    {
        // Особая точка: оба нуля — коэффициенты не определены
        if (a.IsZero && b.IsZero)
            return (BigInteger.Zero, BigInteger.Zero, BigInteger.Zero);

        // Работаем с абсолютными значениями, знак коэффициентов восстанавливаем в конце
        BigInteger signA = a.Sign < 0 ? BigInteger.MinusOne : BigInteger.One;
        BigInteger signB = b.Sign < 0 ? BigInteger.MinusOne : BigInteger.One;
        BigInteger absA = BigInteger.Abs(a);
        BigInteger absB = BigInteger.Abs(b);

        // Итеративный расширенный Евклид над неотрицательными числами.
        // Инвариант: absA*x0 + absB*y0 = old_r
        BigInteger oldR = absA, r = absB;
        BigInteger oldX = BigInteger.One, x = BigInteger.Zero;
        BigInteger oldY = BigInteger.Zero, y = BigInteger.One;

        while (!r.IsZero)
        {
            BigInteger q = oldR / r;               // неотрицательные — обычное деление

            (oldR, r) = (r, oldR - q * r);
            (oldX, x) = (x, oldX - q * x);
            (oldY, y) = (y, oldY - q * y);
        }

        // oldR = gcd(absA, absB) >= 0, oldX*absA + oldY*absB = oldR
        // Возвращаем коэффициенты для исходных a, b:
        BigInteger g = oldR;
        BigInteger resultX = oldX * signA;
        BigInteger resultY = oldY * signB;

        return (g, resultX, resultY);
    }

    // ------------------------------------------------------------------
    // Бинарный Евклид (Штейн)
    // ------------------------------------------------------------------
    public BigInteger BinaryEuclidean(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        if (a.IsZero) return b;
        if (b.IsZero) return a;

        // Общий множитель 2^k
        int shift = 0;
        while (a.IsEven && b.IsEven)
        {
            a >>= 1;
            b >>= 1;
            shift++;
        }

        // Теперь хотя бы одно из a, b нечётно.
        // Приводим a к нечётному.
        while (a.IsEven) a >>= 1;

        do
        {
            while (b.IsEven) b >>= 1;

            // Оба нечётные. Упорядочиваем: a <= b.
            if (a > b)
                (a, b) = (b, a);

            b -= a;   // b становится чётным (нечётное − нечётное)
        } while (!b.IsZero);

        return a << shift;   // gcd = a * 2^shift
    }
}