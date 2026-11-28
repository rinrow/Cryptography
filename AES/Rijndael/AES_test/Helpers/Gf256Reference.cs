using System.Numerics;

namespace AES_test.Helpers;

/// <summary>
/// Независимая эталонная реализация GF(256) и полиномиальной арифметики.
/// Намеренно не использует типы и сервисы проекта Rijndael:
/// нужна как внешний оракул для тестов.
/// </summary>
internal static class Gf256Reference
{
    private const uint FieldBit = 0x100u;

    /// <summary>Умножение в GF(256) "русским крестьянским" методом с редукцией.</summary>
    public static byte Multiply(byte a, byte b, byte modulusLowByte)
    {
        uint modulus = FieldBit | modulusLowByte;
        uint result = 0u;
        uint left = a;
        uint right = b;

        for (int bit = 0; bit < 8; bit++)
        {
            if ((right & 1u) != 0u)
                result ^= left;

            right >>= 1;
            left <<= 1;

            if ((left & FieldBit) != 0u)
                left ^= modulus;
        }

        return (byte)result;
    }

    /// <summary>Обратный элемент полным перебором по эталонному умножению.</summary>
    public static byte Inverse(byte a, byte modulusLowByte)
    {
        for (int candidate = 1; candidate < 256; candidate++)
        {
            if (Multiply(a, (byte)candidate, modulusLowByte) == 1)
                return (byte)candidate;
        }

        throw new InvalidOperationException(
            $"У элемента 0x{a:X2} нет обратного по модулю 0x{modulusLowByte:X2}.");
    }

    /// <summary>Остаток от деления полиномов, независимая реализация деления в столбик.</summary>
    public static uint PolynomialRemainder(uint dividend, uint divisor)
    {
        int divisorDegree = Degree(divisor);

        for (int shift = Degree(dividend) - divisorDegree; shift >= 0; shift--)
        {
            if (((dividend >> (shift + divisorDegree)) & 1u) != 0u)
                dividend ^= divisor << shift;
        }

        return dividend;
    }

    /// <summary>Проверка неприводимости перебором делителей степеней 1..deg/2.</summary>
    public static bool IsIrreducible(uint polynomial)
    {
        int degree = Degree(polynomial);

        for (int divisorDegree = 1; divisorDegree <= degree / 2; divisorDegree++)
        {
            uint leading = 1u << divisorDegree;

            for (uint tail = 0u; tail < (1u << divisorDegree); tail++)
            {
                if (PolynomialRemainder(polynomial, leading | tail) == 0u)
                    return false;
            }
        }

        return true;
    }

    public static int Degree(uint polynomial)
        => polynomial == 0u ? -1 : 31 - BitOperations.LeadingZeroCount(polynomial);
}
