using System.Numerics;
using RSA_lab.Services.Interfaces;
using RSA_lab.Core;

namespace RSA_lab.Services.Implementations;

/// <summary>
/// Stateless-реализация символов Лежандра и Якоби.
/// Лежандр — через критерий Эйлера с использованием IModPowService (свой square-and-multiply).
/// Якоби — итеративно через квадратичный закон взаимности (без факторизации).
/// </summary>
public sealed class QuadraticResidueService : IQuadraticResidueService
{
    private readonly IModPowService _powMod;

    public QuadraticResidueService(IModPowService powMod)
    {
        _powMod = powMod ?? throw new ArgumentNullException(nameof(powMod));
    }

    public int Legendre(BigInteger a, BigInteger p)
    {
        if (p <= 2 || p.IsEven)
            throw new ArgumentException("p должно быть нечётным простым > 2.", nameof(p));

        // Приводим a к диапазону [0, p)
        a = BigIntegerMath.Mod(a, p);

        if (a.IsZero)
            return 0;

        // Критерий Эйлера: a^((p-1)/2) mod p
        BigInteger exponent = (p - 1) / 2;
        BigInteger result = _powMod.PowMod(a, exponent, p);

        // result должен быть 1 или p-1 (=-1 mod p)
        if (result.IsOne)
            return 1;
        if (result == p - 1)
            return -1;

        // Сюда попасть не должны, если p простое.
        // На случай составного p — сообщаем явно (символ Лежандра определён только для простых p).
        throw new InvalidOperationException(
            $"p = {p} не является простым: критерий Эйлера дал {result}, ожидалось 1 или p-1.");
    }

    public int Jacobi(BigInteger a, BigInteger n)
    {
        if (n <= 0 || n.IsEven)
            throw new ArgumentException("n должно быть нечётным положительным.", nameof(n));

        a = BigIntegerMath.Mod(a, n);

        int result = 1;

        while (!a.IsZero)
        {
            // Выносим множители 2 из a (с учётом (2/n) = (-1)^((n^2-1)/8))
            while (a.IsEven)
            {
                a >>= 1;
                BigInteger nMod8 = n & 7; // n mod 8
                if (nMod8 == 3 || nMod8 == 5)
                    result = -result;
            }

            // Квадратичный закон взаимности: (a/n) = (n/a) * (-1)^(((a-1)/2)*((n-1)/2))
            // Меняем a и n местами.
            (a, n) = (n, a);

            // Если оба ≡ 3 (mod 4), меняем знак
            if ((a & 3) == 3 && (n & 3) == 3)
                result = -result;

            a = BigIntegerMath.Mod(a, n);
        }

        // Если n == 1 — символ равен result, иначе a == 0 и n > 1 → 0
        return n.IsOne ? result : 0;
    }
}
