using Rijndael.Core;
using Rijndael.Gf256.Interfaces;

namespace AES_test.Helpers;

/// <summary>
/// Обёртка над настоящим GF(256)-сервисом, которая считает вызовы.
/// Нужна, чтобы доказать: прямая и обратная S-матрицы строятся независимо
/// (обращение к одной не должно использовать/переиспользовать другую).
/// </summary>
internal sealed class SpyGf256Service : IGf256Service
{
    private readonly IGf256Service _inner;
    private int _inverseCalls;
    private int _multiplyCalls;

    public SpyGf256Service(IGf256Service inner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public int InverseCalls => Volatile.Read(ref _inverseCalls);

    public int MultiplyCalls => Volatile.Read(ref _multiplyCalls);

    public void ResetCounters()
    {
        Interlocked.Exchange(ref _inverseCalls, 0);
        Interlocked.Exchange(ref _multiplyCalls, 0);
    }

    public byte Add(byte a, byte b) => _inner.Add(a, b);

    public byte Multiply(byte a, byte b, byte modulus)
    {
        Interlocked.Increment(ref _multiplyCalls);
        return _inner.Multiply(a, b, modulus);
    }

    public byte Inverse(byte a, byte modulus)
    {
        Interlocked.Increment(ref _inverseCalls);
        return _inner.Inverse(a, modulus);
    }

    public bool IsIrreducible(byte modulus) => _inner.IsIrreducible(modulus);

    public bool IsIrreducible(BinaryPolynomial polynomial) => _inner.IsIrreducible(polynomial);

    public IReadOnlyList<byte> GetIrreduciblePolynomials() => _inner.GetIrreduciblePolynomials();

    public IReadOnlyList<BinaryPolynomial> Factorize(BinaryPolynomial polynomial)
        => _inner.Factorize(polynomial);
}
