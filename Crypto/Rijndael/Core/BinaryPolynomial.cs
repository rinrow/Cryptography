using System.Numerics;
using System.Text;

namespace Rijndael.Core;

/// <summary>
/// Двоичный полином над GF(2): коэффициенты принимают значения 0 или 1,
/// бит с номером i хранит коэффициент при x^i.
/// Неизменяемый значимый тип; степень определяется старшим ненулевым битом.
/// </summary>
public readonly struct BinaryPolynomial : IEquatable<BinaryPolynomial>
{
    /// <summary>Максимальная степень, представимая в <see cref="uint"/>.</summary>
    public const int MaxDegree = 31;

    /// <summary>Нулевой полином.</summary>
    public static readonly BinaryPolynomial Zero = new(0u);

    /// <summary>Единичный полином (константа 1).</summary>
    public static readonly BinaryPolynomial One = new(1u);

    private readonly uint _coefficients;

    public BinaryPolynomial(uint coefficients) => _coefficients = coefficients;

    /// <summary>Битовая маска коэффициентов: бит i — коэффициент при x^i.</summary>
    public uint Coefficients => _coefficients;

    /// <summary>Степень полинома; для нулевого полинома равна -1.</summary>
    public int Degree => _coefficients == 0u ? -1 : 31 - BitOperations.LeadingZeroCount(_coefficients);

    public bool IsZero => _coefficients == 0u;

    public bool IsOne => _coefficients == 1u;

    /// <summary>Возвращает коэффициент при x^<paramref name="exponent"/>.</summary>
    public bool HasCoefficient(int exponent)
    {
        if (exponent < 0 || exponent > MaxDegree)
            throw new ArgumentOutOfRangeException(
                nameof(exponent), exponent, $"Степень должна быть в диапазоне 0..{MaxDegree}.");

        return ((_coefficients >> exponent) & 1u) != 0u;
    }

    /// <summary>Создаёт полином по списку показателей степеней с ненулевыми коэффициентами.</summary>
    public static BinaryPolynomial FromExponents(params int[] exponents)
    {
        ArgumentNullException.ThrowIfNull(exponents);

        uint result = 0u;
        foreach (int exponent in exponents)
        {
            if (exponent < 0 || exponent > MaxDegree)
                throw new ArgumentOutOfRangeException(
                    nameof(exponents), exponent, $"Степень должна быть в диапазоне 0..{MaxDegree}.");

            result |= 1u << exponent;
        }

        return new BinaryPolynomial(result);
    }

    public static BinaryPolynomial FromByte(byte value) => new(value);

    /// <summary>Приводит полином степени не выше 7 к байтовому представлению.</summary>
    public byte ToByte()
    {
        if (_coefficients > byte.MaxValue)
            throw new InvalidOperationException(
                $"Полином {this} не помещается в байт: степень {Degree} больше 7.");

        return (byte)_coefficients;
    }

    // ------------------------------------------------------------------
    // Арифметика над GF(2)[x]
    // ------------------------------------------------------------------

    /// <summary>Сложение полиномов: в характеристике 2 совпадает с вычитанием (XOR).</summary>
    public static BinaryPolynomial operator +(BinaryPolynomial a, BinaryPolynomial b)
        => new(a._coefficients ^ b._coefficients);

    /// <summary>Вычитание полиномов над GF(2) совпадает со сложением.</summary>
    public static BinaryPolynomial operator -(BinaryPolynomial a, BinaryPolynomial b)
        => a + b;

    /// <summary>Умножение полиномов без приведения по модулю (carry-less multiply).</summary>
    public static BinaryPolynomial operator *(BinaryPolynomial a, BinaryPolynomial b)
    {
        if (a.Degree >= 0 && b.Degree >= 0 && a.Degree + b.Degree > MaxDegree)
            throw new OverflowException(
                $"Степень произведения {a.Degree + b.Degree} превышает максимально допустимую ({MaxDegree}).");

        uint result = 0u;
        uint multiplicand = a._coefficients;
        uint multiplier = b._coefficients;

        while (multiplier != 0u)
        {
            if ((multiplier & 1u) != 0u)
                result ^= multiplicand;

            multiplicand <<= 1;
            multiplier >>= 1;
        }

        return new BinaryPolynomial(result);
    }

    /// <summary>
    /// Деление с остатком в GF(2)[x]: <paramref name="dividend"/> = q * <paramref name="divisor"/> + r,
    /// где deg(r) &lt; deg(<paramref name="divisor"/>).
    /// </summary>
    public static BinaryPolynomial DivRem(
        BinaryPolynomial dividend,
        BinaryPolynomial divisor,
        out BinaryPolynomial remainder)
    {
        if (divisor.IsZero)
            throw new DivideByZeroException("Деление на нулевой полином не определено.");

        uint divisorBits = divisor._coefficients;
        int divisorDegree = divisor.Degree;

        uint quotient = 0u;
        uint current = dividend._coefficients;

        for (int shift = dividend.Degree - divisorDegree; shift >= 0; shift--)
        {
            if (((current >> (shift + divisorDegree)) & 1u) != 0u)
            {
                quotient |= 1u << shift;
                current ^= divisorBits << shift;
            }
        }

        remainder = new BinaryPolynomial(current);
        return new BinaryPolynomial(quotient);
    }

    public static BinaryPolynomial operator /(BinaryPolynomial dividend, BinaryPolynomial divisor)
    {
        BinaryPolynomial quotient = DivRem(dividend, divisor, out _);
        return quotient;
    }

    public static BinaryPolynomial operator %(BinaryPolynomial dividend, BinaryPolynomial divisor)
    {
        DivRem(dividend, divisor, out BinaryPolynomial remainder);
        return remainder;
    }

    /// <summary>НОД двух полиномов над GF(2) (алгоритм Евклида).</summary>
    public static BinaryPolynomial Gcd(BinaryPolynomial a, BinaryPolynomial b)
    {
        while (!b.IsZero)
        {
            BinaryPolynomial remainder = a % b;
            a = b;
            b = remainder;
        }

        return a;
    }

    /// <summary>
    /// Расширенный алгоритм Евклида над GF(2)[x].
    /// Возвращает (g, s, t), где g = gcd(a, b) и a*s + b*t = g.
    /// </summary>
    public static (BinaryPolynomial Gcd, BinaryPolynomial S, BinaryPolynomial T) ExtendedGcd(
        BinaryPolynomial a,
        BinaryPolynomial b)
    {
        BinaryPolynomial oldR = a, r = b;
        BinaryPolynomial oldS = One, s = Zero;
        BinaryPolynomial oldT = Zero, t = One;

        while (!r.IsZero)
        {
            BinaryPolynomial quotient = oldR / r;

            // В GF(2) вычитание совпадает со сложением, поэтому знаки не нужны.
            (oldR, r) = (r, oldR + quotient * r);
            (oldS, s) = (s, oldS + quotient * s);
            (oldT, t) = (t, oldT + quotient * t);
        }

        return (oldR, oldS, oldT);
    }

    // ------------------------------------------------------------------
    // Факторизация
    // ------------------------------------------------------------------

    /// <summary>
    /// Разложение полинома на неприводимые над GF(2) множители полным перебором
    /// унитарных полиномов: кандидаты перебираются по возрастанию степени,
    /// каждый делитель извлекается столько раз, какова его кратность.
    /// Множители возвращаются по возрастанию степени, затем по значению коэффициентов.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Полином нулевой или нулевой степени — раскладывать нечего.
    /// </exception>
    public IReadOnlyList<BinaryPolynomial> Factorize()
    {
        if (Degree < 1)
            throw new ArgumentException(
                "Разложение на неприводимые множители определено для ненулевого полинома степени не ниже 1.");

        var factors = new List<BinaryPolynomial>();
        BinaryPolynomial remaining = this;

        // Делители степени больше deg(remaining)/2 не проверяем:
        // если после полного перебора меньших степеней остаток всё ещё
        // составной, у него обязаны быть два множителя степени <= deg/2.
        for (int degree = 1; degree <= remaining.Degree / 2 && !remaining.IsOne; degree++)
        {
            uint leadingTerm = 1u << degree;
            uint tailCount = 1u << degree;

            for (uint tail = 0u; tail < tailCount && !remaining.IsOne; tail++)
            {
                var candidate = new BinaryPolynomial(leadingTerm | tail);

                // Кратные множители извлекаются полностью.
                while (!remaining.IsOne && (remaining % candidate).IsZero)
                {
                    factors.Add(candidate);
                    remaining /= candidate;
                }
            }
        }

        // Остаток либо 1, либо неприводимый полином.
        if (!remaining.IsOne)
            factors.Add(remaining);

        return factors.AsReadOnly();
    }

    // ------------------------------------------------------------------
    // Сравнение и представление
    // ------------------------------------------------------------------

    public bool Equals(BinaryPolynomial other) => _coefficients == other._coefficients;

    public override bool Equals(object? obj) => obj is BinaryPolynomial other && Equals(other);

    public override int GetHashCode() => _coefficients.GetHashCode();

    public static bool operator ==(BinaryPolynomial left, BinaryPolynomial right) => left.Equals(right);

    public static bool operator !=(BinaryPolynomial left, BinaryPolynomial right) => !left.Equals(right);

    /// <summary>Строковое представление, например "x^8 + x^4 + x^3 + x + 1".</summary>
    public override string ToString()
    {
        if (IsZero)
            return "0";

        var builder = new StringBuilder();
        for (int exponent = Degree; exponent >= 0; exponent--)
        {
            if (!HasCoefficient(exponent))
                continue;

            if (builder.Length > 0)
                builder.Append(" + ");

            builder.Append(exponent switch
            {
                0 => "1",
                1 => "x",
                _ => $"x^{exponent}",
            });
        }

        return builder.ToString();
    }
}
