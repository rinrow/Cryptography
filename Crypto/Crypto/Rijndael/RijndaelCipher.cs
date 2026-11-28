 using Gf256Service = global::Rijndael.Gf256.Implementations.Gf256Service;
using IGf256Service = global::Rijndael.Gf256.Interfaces.IGf256Service;
using ISymmetricCipher = global::Crypto.Core.Interfaces.ISymmetricCipher;

namespace Crypto.Rijndael;

/// <summary>
/// Блочный шифр Rijndael.
///
/// Поддерживает блоки 128/192/256 бит и ключи 128/192/256 бит.
/// Модуль над GF(2^8) настраивается в конструкторе; по умолчанию используется
/// модуль AES: x^8 + x^4 + x^3 + x + 1 (байт 0x1B).
///
/// Раундовые ключи можно получить отдельно через <see cref="RijndaelKeyExpansion"/>
/// и переиспользовать для разных блоков перегрузками
/// <see cref="EncryptBlock(byte[], byte[][])"/> и <see cref="DecryptBlock(byte[], byte[][])"/>.
/// </summary>
public sealed class RijndaelCipher : ISymmetricCipher
{
    public const byte DefaultModulus = 0x1B;

    private readonly IGf256Service _gf256;
    private readonly byte _modulus;
    private readonly RijndaelSBoxes _sBoxes;
    private readonly RijndaelKeyExpansion _keyExpansion;
    private readonly RijndaelRoundFunction _roundFunction;

    private byte[][]? _roundKeys;

    public RijndaelCipher(
        int blockSizeBits = 128,
        int keySizeBits = 128,
        byte modulus = DefaultModulus,
        IGf256Service? gf256 = null)
    {
        BlockSizeBytes = RijndaelSizes.ToBytes(blockSizeBits, nameof(blockSizeBits));
        KeySizeBytes = RijndaelSizes.ToBytes(keySizeBits, nameof(keySizeBits));
        Rounds = RijndaelSizes.Rounds(BlockSizeBytes, KeySizeBytes);

        _gf256 = gf256 ?? new Gf256Service();
        _modulus = modulus;

        // S-матрицы создаются лениво: здесь только проверяется модуль.
        _sBoxes = new RijndaelSBoxes(_gf256, modulus);

        _keyExpansion = new RijndaelKeyExpansion(
            blockSizeBits,
            keySizeBits,
            _gf256,
            modulus,
            _sBoxes);

        _roundFunction = new RijndaelRoundFunction(
            blockSizeBits,
            _gf256,
            modulus,
            _sBoxes);
    }

    public int BlockSizeBytes { get; }

    public int KeySizeBytes { get; }

    /// <summary>Число раундов Rijndael.</summary>
    public int Rounds { get; }

    public byte Modulus => _modulus;

    /// <summary>Прямая и обратная S-матрицы, общие для ключевого расписания и раундов.</summary>
    public RijndaelSBoxes SBoxes => _sBoxes;

    /// <summary>
    /// Выполняет расширение ключа и сохраняет раундовые ключи в экземпляре.
    /// </summary>
    public void SetKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));

        if (key.Length != KeySizeBytes)
            throw new ArgumentException(
                $"Ключ Rijndael должен быть {KeySizeBytes} байт, получено {key.Length}.",
                nameof(key));

        _roundKeys = _keyExpansion.ExpandKey(key);
    }

    /// <summary>
    /// Сохраняет заранее вычисленные раундовые ключи.
    /// Позволяет использовать одно расширение ключа для нескольких экземпляров шифра.
    /// </summary>
    public void SetRoundKeys(byte[][] roundKeys)
    {
        ValidateRoundKeys(roundKeys);

        _roundKeys = roundKeys
            .Select(roundKey => (byte[])roundKey.Clone())
            .ToArray();
    }

    public byte[] EncryptBlock(byte[] block)
    {
        EnsureKeySet();
        return EncryptBlock(block, _roundKeys!);
    }

    /// <summary>
    /// Шифрует блок заранее вычисленными раундовыми ключами.
    /// </summary>
    public byte[] EncryptBlock(byte[] block, byte[][] roundKeys)
    {
        ValidateBlock(block);
        ValidateRoundKeys(roundKeys);

        byte[] state = (byte[])block.Clone();

        RijndaelRoundFunction.AddRoundKey(state, roundKeys[0]);

        for (int round = 1; round < Rounds; round++)
            state = _roundFunction.Transform(state, roundKeys[round]);

        // Последний раунд выполняется без MixColumns.
        _roundFunction.SubBytes(state);
        _roundFunction.ShiftRows(state);
        RijndaelRoundFunction.AddRoundKey(state, roundKeys[Rounds]);

        return state;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        EnsureKeySet();
        return DecryptBlock(block, _roundKeys!);
    }

    /// <summary>
    /// Дешифрует блок заранее вычисленными раундовыми ключами.
    /// </summary>
    public byte[] DecryptBlock(byte[] block, byte[][] roundKeys)
    {
        ValidateBlock(block);
        ValidateRoundKeys(roundKeys);

        byte[] state = (byte[])block.Clone();

        RijndaelRoundFunction.AddRoundKey(state, roundKeys[Rounds]);

        for (int round = Rounds - 1; round >= 1; round--)
            state = _roundFunction.InverseTransform(state, roundKeys[round]);

        // Первый раунд обратного преобразования — без InvMixColumns.
        _roundFunction.InvShiftRows(state);
        _roundFunction.InvSubBytes(state);
        RijndaelRoundFunction.AddRoundKey(state, roundKeys[0]);

        return state;
    }

    // ------------------------------------------------------------------
    // Проверки
    // ------------------------------------------------------------------

    private void EnsureKeySet()
    {
        if (_roundKeys is null)
            throw new InvalidOperationException(
                "Ключ не задан. Вызовите SetKey или SetRoundKeys перед [де]шифрованием.");
    }

    private void ValidateBlock(byte[] block)
    {
        if (block is null)
            throw new ArgumentNullException(nameof(block));

        if (block.Length != BlockSizeBytes)
            throw new ArgumentException(
                $"Блок Rijndael должен быть {BlockSizeBytes} байт, получено {block.Length}.",
                nameof(block));
    }

    private void ValidateRoundKeys(byte[][] roundKeys)
    {
        if (roundKeys is null)
            throw new ArgumentNullException(nameof(roundKeys));

        if (roundKeys.Length != Rounds + 1)
            throw new ArgumentException(
                $"Ожидалось {Rounds + 1} раундовых ключей, получено {roundKeys.Length}.",
                nameof(roundKeys));

        for (int round = 0; round < roundKeys.Length; round++)
        {
            if (roundKeys[round] is null)
                throw new ArgumentException(
                    $"Раундовый ключ {round} равен null.", nameof(roundKeys));

            if (roundKeys[round].Length != BlockSizeBytes)
                throw new ArgumentException(
                    $"Раундовый ключ {round} должен быть {BlockSizeBytes} байт, "
                    + $"получено {roundKeys[round].Length}.",
                    nameof(roundKeys));
        }
    }
}
