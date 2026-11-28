using Rijndael.Core;

namespace Rijndael.Gf256.Exceptions;

/// <summary>
/// Исключение при попытке выполнить операцию GF(256) по модулю,
/// который приводим над GF(2) и потому не задаёт поле.
/// </summary>
public sealed class ReducibleModulusException : ArgumentException
{
    public ReducibleModulusException(BinaryPolynomial modulus, string parameterName)
        : base(BuildMessage(modulus), parameterName)
    {
        Modulus = modulus;
    }

    /// <summary>Полный полином-модуль (вместе со старшим членом x^8).</summary>
    public BinaryPolynomial Modulus { get; }

    private static string BuildMessage(BinaryPolynomial modulus)
        => $"Модуль {modulus} (0x{modulus.Coefficients:X3}, байт модуля 0x{(byte)modulus.Coefficients:X2}) "
         + "приводим над GF(2): фактор-кольцо не является полем GF(256).";
}
