using Gf256Service = global::Rijndael.Gf256.Implementations.Gf256Service;
using IGf256Service = global::Rijndael.Gf256.Interfaces.IGf256Service;
using IKeyExpansion = global::Crypto.Core.Interfaces.IKeyExpansion;

namespace Crypto.Rijndael;

/// <summary>
/// Процедура расширения ключа Rijndael.
///
/// Поддерживает ключи 128/192/256 бит и блоки 128/192/256 бит:
/// число раундов Nr = max(Nb, Nk) + 6, где Nb и Nk — размеры блока и ключа в словах.
///
/// Результат <see cref="ExpandKey"/> — массив из Nr + 1 раундовых ключей,
/// каждый длиной в один блок. Полученные ключи можно многократно использовать
/// для шифрования и дешифрования разных блоков.
/// </summary>
public sealed class RijndaelKeyExpansion : IKeyExpansion
{
    private readonly IGf256Service _gf256;
    private readonly byte _modulus;
    private readonly RijndaelSBoxes _sBoxes;
    private readonly int _columns;
    private readonly int _keyWords;

    public RijndaelKeyExpansion(
        int blockSizeBits,
        int keySizeBits,
        IGf256Service? gf256 = null,
        byte modulus = 0x1B,
        RijndaelSBoxes? sBoxes = null)
    {
        BlockSizeBytes = RijndaelSizes.ToBytes(blockSizeBits, nameof(blockSizeBits));
        KeySizeBytes = RijndaelSizes.ToBytes(keySizeBits, nameof(keySizeBits));

        _gf256 = gf256 ?? new Gf256Service();
        _modulus = modulus;
        _sBoxes = sBoxes ?? new RijndaelSBoxes(_gf256, modulus);

        if (_sBoxes.Modulus != modulus)
            throw new ArgumentException(
                "Модуль S-матриц не совпадает с модулем расширения ключа.",
                nameof(sBoxes));

        _columns = BlockSizeBytes / 4;
        _keyWords = KeySizeBytes / 4;
        Rounds = RijndaelSizes.Rounds(BlockSizeBytes, KeySizeBytes);
    }

    public int BlockSizeBytes { get; }

    public int KeySizeBytes { get; }

    /// <summary>Длина каждого раундового ключа в байтах (равна размеру блока).</summary>
    public int RoundKeySizeBytes => BlockSizeBytes;

    /// <summary>Число раундов Rijndael.</summary>
    public int Rounds { get; }

    public byte Modulus => _modulus;

    /// <summary>
    /// Выполняет расширение ключа и возвращает Nr + 1 раундовых ключей.
    /// </summary>
    public byte[][] ExpandKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));

        if (key.Length != KeySizeBytes)
            throw new ArgumentException(
                $"Ключ Rijndael должен быть {KeySizeBytes} байт, получено {key.Length}.",
                nameof(key));

        int totalWords = _columns * (Rounds + 1);
        var words = new byte[totalWords][];

        // Первые Nk слов — сам ключ.
        for (int word = 0; word < _keyWords; word++)
            words[word] = key.AsSpan(word * 4, 4).ToArray();

        byte roundConstant = 0x01;

        for (int word = _keyWords; word < totalWords; word++)
        {
            byte[] temp = (byte[])words[word - 1].Clone();

            if (word % _keyWords == 0)
            {
                temp = RotWord(temp);
                SubWord(temp);
                temp[0] ^= roundConstant;
                roundConstant = _gf256.Multiply(roundConstant, 0x02, _modulus);
            }
            else if (_keyWords > 6 && word % _keyWords == 4)
            {
                SubWord(temp);
            }

            words[word] = XorWords(words[word - _keyWords], temp);
        }

        return GroupRoundKeys(words);
    }

    // ------------------------------------------------------------------
    // Вспомогательные операции над словами
    // ------------------------------------------------------------------

    /// <summary>Циклический сдвиг байтов слова влево: [a0,a1,a2,a3] -> [a1,a2,a3,a0].</summary>
    private static byte[] RotWord(byte[] word)
        => [word[1], word[2], word[3], word[0]];

    /// <summary>Применяет прямую S-матрицу к каждому байту слова.</summary>
    private void SubWord(byte[] word)
    {
        byte[] sBox = _sBoxes.Forward;

        for (int i = 0; i < word.Length; i++)
            word[i] = sBox[word[i]];
    }

    private static byte[] XorWords(byte[] left, byte[] right)
    {
        var result = new byte[4];

        for (int i = 0; i < 4; i++)
            result[i] = (byte)(left[i] ^ right[i]);

        return result;
    }

    private byte[][] GroupRoundKeys(byte[][] words)
    {
        var roundKeys = new byte[Rounds + 1][];

        for (int round = 0; round <= Rounds; round++)
        {
            var roundKey = new byte[BlockSizeBytes];

            for (int word = 0; word < _columns; word++)
            {
                Buffer.BlockCopy(
                    words[round * _columns + word],
                    0,
                    roundKey,
                    word * 4,
                    4);
            }

            roundKeys[round] = roundKey;
        }

        return roundKeys;
    }
}
