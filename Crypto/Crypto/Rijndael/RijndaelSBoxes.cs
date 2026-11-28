using BinaryPolynomial = global::Rijndael.Core.BinaryPolynomial;
using IGf256Service = global::Rijndael.Gf256.Interfaces.IGf256Service;
using ReducibleModulusException = global::Rijndael.Gf256.Exceptions.ReducibleModulusException;

namespace Crypto.Rijndael;

/// <summary>
/// Прямая и обратная S-матрицы Rijndael для заданного модуля над GF(2^8).
///
/// Обе матрицы вычисляются независимо друг от друга по математическому определению:
///   S(x)   = Affine(x^-1),
///   S^-1(y) = (Affine^-1(y))^-1.
/// Прямая матрица не строится из обратной и наоборот.
///
/// Инициализация отложенная: массивы создаются при первом обращении
/// к <see cref="Forward"/> или <see cref="Inverse"/>.
/// </summary>
public sealed class RijndaelSBoxes
{
    private readonly IGf256Service _gf256;
    private readonly byte _modulus;
    private readonly Lazy<byte[]> _forward;
    private readonly Lazy<byte[]> _inverse;

    public RijndaelSBoxes(IGf256Service gf256, byte modulus)
    {
        _gf256 = gf256 ?? throw new ArgumentNullException(nameof(gf256));

        if (!gf256.IsIrreducible(modulus))
            throw new ReducibleModulusException(
                new BinaryPolynomial(0x100u | modulus),
                nameof(modulus));

        _modulus = modulus;
        _forward = new Lazy<byte[]>(BuildForward);
        _inverse = new Lazy<byte[]>(BuildInverse);
    }

    /// <summary>Байт модуля; старший член x^8 подразумевается.</summary>
    public byte Modulus => _modulus;

    /// <summary>Признак того, что прямая S-матрица уже построена.</summary>
    public bool IsForwardInitialized => _forward.IsValueCreated;

    /// <summary>Признак того, что обратная S-матрица уже построена.</summary>
    public bool IsInverseInitialized => _inverse.IsValueCreated;

    /// <summary>Прямая S-матрица (SubBytes).</summary>
    public byte[] Forward => _forward.Value;

    /// <summary>Обратная S-матрица (InvSubBytes).</summary>
    public byte[] Inverse => _inverse.Value;

    // ------------------------------------------------------------------
    // Построение матриц
    // ------------------------------------------------------------------

    private byte[] BuildForward()
    {
        var sBox = new byte[256];

        for (int value = 0; value < 256; value++)
        {
            byte multiplicativeInverse = value == 0
                ? (byte)0
                : _gf256.Inverse((byte)value, _modulus);

            sBox[value] = Affine(multiplicativeInverse);
        }

        return sBox;
    }

    private byte[] BuildInverse()
    {
        var inverseSBox = new byte[256];

        for (int value = 0; value < 256; value++)
        {
            byte preimage = InverseAffine((byte)value);

            inverseSBox[value] = preimage == 0
                ? (byte)0
                : _gf256.Inverse(preimage, _modulus);
        }

        return inverseSBox;
    }

    // ------------------------------------------------------------------
    // Аффинные преобразования над GF(2)
    // ------------------------------------------------------------------

    /// <summary>Прямое аффинное преобразование: b ^ rotl(b,1..4) ^ 0x63.</summary>
    private static byte Affine(byte value)
    {
        byte rotated = value;
        byte result = value;

        for (int shift = 0; shift < 4; shift++)
        {
            rotated = RotateLeft(rotated);
            result ^= rotated;
        }

        return (byte)(result ^ 0x63);
    }

    /// <summary>Обратное аффинное преобразование: rotl(b,1) ^ rotl(b,3) ^ rotl(b,6) ^ 0x05.</summary>
    private static byte InverseAffine(byte value)
    {
        byte rotate1 = RotateLeft(value);
        byte rotate3 = RotateLeft(RotateLeft(rotate1));
        byte rotate6 = RotateLeft(RotateLeft(RotateLeft(rotate3)));

        return (byte)(rotate1 ^ rotate3 ^ rotate6 ^ 0x05);
    }

    private static byte RotateLeft(byte value)
        => (byte)((value << 1) | (value >> 7));
}
