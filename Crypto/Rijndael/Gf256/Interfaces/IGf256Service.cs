using Rijndael.Core;

namespace Rijndael.Gf256.Interfaces;

/// <summary>
/// Stateless-сервис арифметики в поле GF(256) = GF(2)[x] / (m(x)),
/// где m(x) — неприводимый двоичный полином степени 8.
/// </summary>
/// <remarks>
/// Элементы поля передаются и возвращаются как <see cref="byte"/>: бит i — коэффициент при x^i.
/// Модуль также задаётся одним байтом: хранятся младшие 8 коэффициентов,
/// а старший член x^8 подразумевается (например, модуль AES — 0x1B = x^8 + x^4 + x^3 + x + 1).
/// Все вычисления выполняются битовыми операциями над <see cref="uint"/>.
/// </remarks>
public interface IGf256Service
{
    /// <summary>Сложение элементов GF(256): побитовый XOR.</summary>
    byte Add(byte a, byte b);

    /// <summary>
    /// Умножение элементов GF(256) по модулю-полиному степени 8.
    /// </summary>
    /// <exception cref="Exceptions.ReducibleModulusException">
    /// Модуль приводим над GF(2), поэтому фактор-кольцо не является полем GF(256).
    /// </exception>
    byte Multiply(byte a, byte b, byte modulus);

    /// <summary>
    /// Обратный элемент в GF(256) по модулю-полиному степени 8
    /// (расширенный алгоритм Евклида над GF(2)[x]).
    /// </summary>
    /// <exception cref="Exceptions.ReducibleModulusException">
    /// Модуль приводим над GF(2), поэтому фактор-кольцо не является полем GF(256).
    /// </exception>
    byte Inverse(byte a, byte modulus);

    /// <summary>
    /// Проверка, является ли полином x^8 + <paramref name="modulus"/> неприводимым над GF(2).
    /// </summary>
    bool IsIrreducible(byte modulus);

    /// <summary>Проверка неприводимости двоичного полинома произвольной степени над GF(2).</summary>
    bool IsIrreducible(BinaryPolynomial polynomial);

    /// <summary>
    /// Коллекция всех неприводимых над GF(2) полиномов степени 8 (ровно 30 штук).
    /// Каждый элемент — младший байт полинома; старший член x^8 подразумевается.
    /// </summary>
    IReadOnlyList<byte> GetIrreduciblePolynomials();

    /// <summary>
    /// Разложение двоичного полинома произвольной степени на неприводимые над GF(2) множители.
    /// Кратные множители присутствуют в результате столько раз, какова их кратность.
    /// Каждый множитель степени n порождает поле GF(2^n).
    /// </summary>
    IReadOnlyList<BinaryPolynomial> Factorize(BinaryPolynomial polynomial);
}
