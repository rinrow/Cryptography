using Gf256Service = global::Rijndael.Gf256.Implementations.Gf256Service;
using IGf256Service = global::Rijndael.Gf256.Interfaces.IGf256Service;
using IRoundFunction = global::Crypto.Core.Interfaces.IRoundFunction;

namespace Crypto.Rijndael;

/// <summary>
/// Раундовое преобразование Rijndael.
///
/// Прямой раунд: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey.
/// Обратный раунд: InvShiftRows -> InvSubBytes -> AddRoundKey -> InvMixColumns.
/// Последний раунд (без MixColumns) собирает сам <see cref="RijndaelCipher"/>.
/// </summary>
public sealed class RijndaelRoundFunction : IRoundFunction
{
    private readonly IGf256Service _gf256;
    private readonly byte _modulus;
    private readonly RijndaelSBoxes _sBoxes;
    private readonly int _blockSizeBytes;
    private readonly int _columns;

    public RijndaelRoundFunction(
        int blockSizeBits,
        IGf256Service? gf256 = null,
        byte modulus = 0x1B,
        RijndaelSBoxes? sBoxes = null)
    {
        _blockSizeBytes = RijndaelSizes.ToBytes(blockSizeBits, nameof(blockSizeBits));
        _columns = _blockSizeBytes / 4;

        _gf256 = gf256 ?? new Gf256Service();
        _modulus = modulus;
        _sBoxes = sBoxes ?? new RijndaelSBoxes(_gf256, modulus);

        if (_sBoxes.Modulus != modulus)
            throw new ArgumentException(
                "Модуль S-матриц не совпадает с модулем раундовой функции.",
                nameof(sBoxes));
    }

    public int BlockSizeBytes => _blockSizeBytes;

    public byte Modulus => _modulus;

    /// <summary>Полный прямой раунд Rijndael.</summary>
    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        Validate(block, roundKey);

        byte[] state = (byte[])block.Clone();

        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, roundKey);

        return state;
    }

    /// <summary>Полный обратный раунд Rijndael.</summary>
    public byte[] InverseTransform(byte[] block, byte[] roundKey)
    {
        Validate(block, roundKey);

        byte[] state = (byte[])block.Clone();

        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, roundKey);
        InvMixColumns(state);

        return state;
    }

    // ------------------------------------------------------------------
    // Отдельные преобразования
    // ------------------------------------------------------------------

    public void SubBytes(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        byte[] sBox = _sBoxes.Forward;

        for (int i = 0; i < state.Length; i++)
            state[i] = sBox[state[i]];
    }

    public void InvSubBytes(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        byte[] inverseSBox = _sBoxes.Inverse;

        for (int i = 0; i < state.Length; i++)
            state[i] = inverseSBox[state[i]];
    }

    public void ShiftRows(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        ReadOnlySpan<int> shifts = RijndaelSizes.ShiftOffsets(_columns);

        for (int row = 0; row < 4; row++)
            ShiftRow(state, row, shifts[row], inverse: false);
    }

    public void InvShiftRows(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        ReadOnlySpan<int> shifts = RijndaelSizes.ShiftOffsets(_columns);

        for (int row = 0; row < 4; row++)
            ShiftRow(state, row, shifts[row], inverse: true);
    }

    public void  MixColumns(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        for (int column = 0; column < _columns; column++)
        {
            int offset = column * 4;

            byte a0 = state[offset];
            byte a1 = state[offset + 1];
            byte a2 = state[offset + 2];
            byte a3 = state[offset + 3];

            state[offset] = (byte)(Mul(a0, 0x02) ^ Mul(a1, 0x03) ^ a2 ^ a3);
            state[offset + 1] = (byte)(a0 ^ Mul(a1, 0x02) ^ Mul(a2, 0x03) ^ a3);
            state[offset + 2] = (byte)(a0 ^ a1 ^ Mul(a2, 0x02) ^ Mul(a3, 0x03));
            state[offset + 3] = (byte)(Mul(a0, 0x03) ^ a1 ^ a2 ^ Mul(a3, 0x02));
        }
    }

    public void InvMixColumns(Span<byte> state)
    {
        EnsureStateLength(state.Length);

        for (int column = 0; column < _columns; column++)
        {
            int offset = column * 4;

            byte a0 = state[offset];
            byte a1 = state[offset + 1];
            byte a2 = state[offset + 2];
            byte a3 = state[offset + 3];

            state[offset] = (byte)(Mul(a0, 0x0E) ^ Mul(a1, 0x0B) ^ Mul(a2, 0x0D) ^ Mul(a3, 0x09));
            state[offset + 1] = (byte)(Mul(a0, 0x09) ^ Mul(a1, 0x0E) ^ Mul(a2, 0x0B) ^ Mul(a3, 0x0D));
            state[offset + 2] = (byte)(Mul(a0, 0x0D) ^ Mul(a1, 0x09) ^ Mul(a2, 0x0E) ^ Mul(a3, 0x0B));
            state[offset + 3] = (byte)(Mul(a0, 0x0B) ^ Mul(a1, 0x0D) ^ Mul(a2, 0x09) ^ Mul(a3, 0x0E));
        }
    }

    /// <summary>AddRoundKey: побайтовый XOR состояния с раундовым ключом.</summary>
    public static void AddRoundKey(Span<byte> state, ReadOnlySpan<byte> roundKey)
    {
        if (state.Length != roundKey.Length)
            throw new ArgumentException(
                $"Длина состояния ({state.Length}) не совпадает с длиной раундового ключа ({roundKey.Length}).",
                nameof(roundKey));

        for (int i = 0; i < state.Length; i++)
            state[i] ^= roundKey[i];
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private byte Mul(byte value, byte factor)
        => _gf256.Multiply(value, factor, _modulus);

    private void ShiftRow(Span<byte> state, int row, int shift, bool inverse)
    {
        if (shift == 0)
            return;

        Span<byte> rowValues = stackalloc byte[_columns];

        for (int column = 0; column < _columns; column++)
            rowValues[column] = state[row + 4 * column];

        for (int column = 0; column < _columns; column++)
        {
            int source = inverse
                ? (column - shift + _columns) % _columns
                : (column + shift) % _columns;

            state[row + 4 * column] = rowValues[source];
        }
    }

    private void Validate(byte[] block, byte[] roundKey)
    {
        if (block is null)
            throw new ArgumentNullException(nameof(block));

        if (roundKey is null)
            throw new ArgumentNullException(nameof(roundKey));

        if (block.Length != _blockSizeBytes)
            throw new ArgumentException(
                $"Блок Rijndael должен быть {_blockSizeBytes} байт, получено {block.Length}.",
                nameof(block));

        if (roundKey.Length != _blockSizeBytes)
            throw new ArgumentException(
                $"Раундовый ключ должен быть {_blockSizeBytes} байт, получено {roundKey.Length}.",
                nameof(roundKey));
    }

    private void EnsureStateLength(int length)
    {
        if (length != _blockSizeBytes)
            throw new ArgumentException(
                $"Состояние Rijndael должно быть {_blockSizeBytes} байт, получено {length}.",
                "state");
    }
}
