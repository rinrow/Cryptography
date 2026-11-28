using System.Collections.ObjectModel;
using Rijndael.Core;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Interfaces;

namespace Rijndael.Gf256.Implementations;

/// <summary>
/// Stateless-реализация арифметики GF(256) и операций над двоичными полиномами
/// без использования готовых криптографических библиотек.
/// Все вычисления построены на битовых операциях (XOR, сдвиги, маски).
/// </summary>
public sealed class Gf256Service : IGf256Service
{
    /// <summary>Степень полинома-модуля, задающего поле GF(2^8).</summary>
    public const int FieldDegree = 8;

    /// <summary>Количество элементов GF(256).</summary>
    public const int FieldSize = 1 << FieldDegree;

    // Таблица неприводимости всех 256 модулей x^8 + b строится один раз.
    private static readonly bool[] IrreducibilityTable = BuildIrreducibilityTable();

    private static readonly ReadOnlyCollection<byte> IrreduciblePolynomials = BuildIrreduciblePolynomials();

    // ------------------------------------------------------------------
    // Арифметика GF(256)
    // ------------------------------------------------------------------

    public byte Add(byte a, byte b) => (byte)(a ^ b);

    public byte Multiply(byte a, byte b, byte modulus)
    {
        EnsureIrreducibleModulus(modulus);

        BinaryPolynomial product = new BinaryPolynomial(a) * new BinaryPolynomial(b);
        return (product % ToModulusPolynomial(modulus)).ToByte();
    }

    public byte Inverse(byte a, byte modulus)
    {
        EnsureIrreducibleModulus(modulus);

        if (a == 0)
            throw new ArgumentException("Нулевой элемент не имеет обратного в GF(256).", nameof(a));

        // a * s + m * t = gcd(a, m); для неприводимого m и a != 0 gcd = 1.
        (BinaryPolynomial gcd, BinaryPolynomial s, _) =
            BinaryPolynomial.ExtendedGcd(new BinaryPolynomial(a), ToModulusPolynomial(modulus));

        if (!gcd.IsOne)
            throw new InvalidOperationException(
                $"Элемент 0x{a:X2} не обратим по модулю 0x{modulus:X2}: gcd = {gcd}.");

        return (s % ToModulusPolynomial(modulus)).ToByte();
    }

    // ------------------------------------------------------------------
    // Неприводимость
    // ------------------------------------------------------------------

    public bool IsIrreducible(byte modulus) => IrreducibilityTable[modulus];

    public bool IsIrreducible(BinaryPolynomial polynomial) => IsIrreducibleCore(polynomial);

    public IReadOnlyList<byte> GetIrreduciblePolynomials() => IrreduciblePolynomials;

    /// <summary>
    /// Перебор всех унитарных делителей степеней 1..deg/2.
    /// Если полином приводим, у него обязательно есть делитель такой степени.
    /// Для степени 8 проверяются 2 + 4 + 8 + 16 = 30 кандидатов.
    /// </summary>
    private static bool IsIrreducibleCore(BinaryPolynomial polynomial)
    {
        int degree = polynomial.Degree;
        if (degree < 2)
            throw new ArgumentException(
                $"Неприводимость определяется для полиномов степени не ниже 2; получен {polynomial}.",
                nameof(polynomial));

        for (int divisorDegree = 1; divisorDegree <= degree / 2; divisorDegree++)
        {
            uint leadingTerm = 1u << divisorDegree;       // унитарный член x^d
            uint tailCount = 1u << divisorDegree;         // 2^d вариантов младших коэффициентов

            for (uint tail = 0u; tail < tailCount; tail++)
            {
                if ((polynomial % new BinaryPolynomial(leadingTerm | tail)).IsZero)
                    return false;
            }
        }

        return true;
    }

    // ------------------------------------------------------------------
    // Разложение на неприводимые множители
    // ------------------------------------------------------------------

    public IReadOnlyList<BinaryPolynomial> Factorize(BinaryPolynomial polynomial)
    {
        if (polynomial.Degree < 1)
            throw new ArgumentException(
                "Разложение на неприводимые множители определено для ненулевого полинома степени не ниже 1.",
                nameof(polynomial));

        var factors = new List<BinaryPolynomial>();
        BinaryPolynomial remaining = polynomial;
        int maxDivisorDegree = polynomial.Degree / 2;

        for (int degree = 1; degree <= maxDivisorDegree && !remaining.IsOne; degree++)
        {
            // Если степень остатка меньше степени делителя, дальнейший перебор бесполезен.
            if (degree > remaining.Degree)
                break;

            uint leadingTerm = 1u << degree;
            uint tailCount = 1u << degree;

            for (uint tail = 0u; tail < tailCount && !remaining.IsOne; tail++)
            {
                var candidate = new BinaryPolynomial(leadingTerm | tail);

                // Кратные множители извлекаются полностью.
                while ((remaining % candidate).IsZero)
                {
                    factors.Add(candidate);
                    remaining /= candidate;
                }
            }
        }

        // После удаления всех множителей степени <= deg/2 остаток либо 1, либо неприводим.
        if (!remaining.IsOne)
            factors.Add(remaining);

        return factors.AsReadOnly();
    }

    // ------------------------------------------------------------------
    // Построение таблиц
    // ------------------------------------------------------------------

    private static bool[] BuildIrreducibilityTable()
    {
        var table = new bool[FieldSize];

        for (int lowByte = 0; lowByte < FieldSize; lowByte++)
            table[lowByte] = IsIrreducibleCore(ToModulusPolynomial((byte)lowByte));

        return table;
    }

    private static ReadOnlyCollection<byte> BuildIrreduciblePolynomials()
    {
        var result = new List<byte>(30);

        for (int lowByte = 0; lowByte < FieldSize; lowByte++)
        {
            if (IrreducibilityTable[lowByte])
                result.Add((byte)lowByte);
        }

        return result.AsReadOnly();
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    /// <summary>Дополняет младший байт старшим членом x^8 до полного полинома степени 8.</summary>
    private static BinaryPolynomial ToModulusPolynomial(byte modulus)
        => new((uint)modulus | (uint)FieldSize);

    /// <summary>Проверяет, что модуль задаёт поле, иначе выбрасывает исключение.</summary>
    private static void EnsureIrreducibleModulus(byte modulus)
    {
        if (!IrreducibilityTable[modulus])
            throw new ReducibleModulusException(ToModulusPolynomial(modulus), nameof(modulus));
    }
}
