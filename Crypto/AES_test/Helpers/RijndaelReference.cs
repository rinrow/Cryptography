namespace AES_test.Helpers;

/// <summary>
/// Независимая эталонная реализация Rijndael (FIPS-197 / спецификация AES submission).
///
/// Намеренно написана иначе, чем реализация проекта:
///   * состояние хранится как матрица [строка, столбец], а не плоский массив;
///   * ключевое расписание строится на uint-словах;
///   * аффинное преобразование S-матрицы задано явной битовой матрицей,
///     а обратная S-матрица получается обращением перестановки (не обратным аффинным
///     преобразованием), поэтому реализация обратного аффинного преобразования
///     проверяется независимо.
///
/// Использует только <see cref="Gf256Reference"/> как оракул арифметики GF(2^8).
/// </summary>
internal static class RijndaelReference
{
    private static readonly Dictionary<byte, (byte[] Forward, byte[] Inverse)> SBoxCache = [];
    private static readonly Lock SBoxLock = new();

    // ------------------------------------------------------------------
    // Публичный API
    // ------------------------------------------------------------------

    public static int Rounds(int blockBytes, int keyBytes)
        => Math.Max(blockBytes, keyBytes) / 4 + 6;

    public static byte[][] ExpandKey(byte[] key, int blockBytes, int keyBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        int nk = keyBytes / 4;
        int nr = Rounds(blockBytes, keyBytes);
        int totalWords = nb * (nr + 1);

        var words = new uint[totalWords];

        for (int i = 0; i < nk; i++)
            words[i] = ReadBigEndian(key, i * 4);

        (byte[] forward, _) = GetSBoxes(modulus);

        uint roundConstant = 0x01;

        for (int i = nk; i < totalWords; i++)
        {
            uint temp = words[i - 1];

            if (i % nk == 0)
            {
                temp = SubWord(RotWord(temp), forward) ^ (roundConstant << 24);
                roundConstant = Gf256Reference.Multiply((byte)roundConstant, 0x02, modulus);
            }
            else if (nk > 6 && i % nk == 4)
            {
                temp = SubWord(temp, forward);
            }

            words[i] = words[i - nk] ^ temp;
        }

        var roundKeys = new byte[nr + 1][];

        for (int round = 0; round <= nr; round++)
        {
            var roundKey = new byte[blockBytes];

            for (int column = 0; column < nb; column++)
                WriteBigEndian(roundKey, column * 4, words[round * nb + column]);

            roundKeys[round] = roundKey;
        }

        return roundKeys;
    }

    public static byte[] Encrypt(
        byte[] block, byte[][] roundKeys, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        int nr = roundKeys.Length - 1;

        byte[,] state = ToState(block, nb);
        AddRoundKey(state, roundKeys[0], nb);

        for (int round = 1; round < nr; round++)
        {
            SubBytes(state, modulus);
            ShiftRows(state, nb);
            MixColumns(state, nb, modulus);
            AddRoundKey(state, roundKeys[round], nb);
        }

        SubBytes(state, modulus);
        ShiftRows(state, nb);
        AddRoundKey(state, roundKeys[nr], nb);

        return FromState(state, nb);
    }

    public static byte[] Decrypt(
        byte[] block, byte[][] roundKeys, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        int nr = roundKeys.Length - 1;

        byte[,] state = ToState(block, nb);
        AddRoundKey(state, roundKeys[nr], nb);

        for (int round = nr - 1; round >= 1; round--)
        {
            InvShiftRows(state, nb);
            InvSubBytes(state, modulus);
            AddRoundKey(state, roundKeys[round], nb);
            InvMixColumns(state, nb, modulus);
        }

        InvShiftRows(state, nb);
        InvSubBytes(state, modulus);
        AddRoundKey(state, roundKeys[0], nb);

        return FromState(state, nb);
    }

    // ------------------------------------------------------------------
    // Публичные обёртки над отдельными преобразованиями
    // ------------------------------------------------------------------

    public static byte[] SubBytes(byte[] state, byte modulus)
    {
        byte[,] matrix = ToState(state, state.Length / 4);
        SubBytes(matrix, modulus);
        return FromState(matrix, state.Length / 4);
    }

    public static byte[] InvSubBytes(byte[] state, byte modulus)
    {
        byte[,] matrix = ToState(state, state.Length / 4);
        InvSubBytes(matrix, modulus);
        return FromState(matrix, state.Length / 4);
    }

    public static byte[] ShiftRows(byte[] state, int blockBytes)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);
        ShiftRows(matrix, nb);
        return FromState(matrix, nb);
    }

    public static byte[] InvShiftRows(byte[] state, int blockBytes)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);
        InvShiftRows(matrix, nb);
        return FromState(matrix, nb);
    }

    public static byte[] MixColumns(byte[] state, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);
        MixColumns(matrix, nb, modulus);
        return FromState(matrix, nb);
    }

    public static byte[] InvMixColumns(byte[] state, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);
        InvMixColumns(matrix, nb, modulus);
        return FromState(matrix, nb);
    }

    public static byte[] Round(byte[] state, byte[] roundKey, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);

        SubBytes(matrix, modulus);
        ShiftRows(matrix, nb);
        MixColumns(matrix, nb, modulus);
        AddRoundKey(matrix, roundKey, nb);

        return FromState(matrix, nb);
    }

    public static byte[] InverseRound(byte[] state, byte[] roundKey, int blockBytes, byte modulus)
    {
        int nb = blockBytes / 4;
        byte[,] matrix = ToState(state, nb);

        InvShiftRows(matrix, nb);
        InvSubBytes(matrix, modulus);
        AddRoundKey(matrix, roundKey, nb);
        InvMixColumns(matrix, nb, modulus);

        return FromState(matrix, nb);
    }

    // ------------------------------------------------------------------
    // S-матрицы
    // ------------------------------------------------------------------

    public static (byte[] Forward, byte[] Inverse) GetSBoxes(byte modulus)
    {
        lock (SBoxLock)
        {
            if (SBoxCache.TryGetValue(modulus, out var cached))
                return cached;

            var forward = new byte[256];

            for (int value = 0; value < 256; value++)
            {
                byte inverse = value == 0
                    ? (byte)0
                    : Gf256Reference.Inverse((byte)value, modulus);

                forward[value] = AffineByMatrix(inverse);
            }

            // Обратная таблица — обращение перестановки прямого преобразования.
            var inverseTable = new byte[256];

            for (int value = 0; value < 256; value++)
                inverseTable[forward[value]] = (byte)value;

            var result = (forward, inverseTable);
            SBoxCache[modulus] = result;
            return result;
        }
    }

    /// <summary>Прямое аффинное преобразование по явной битовой матрице FIPS-197.</summary>
    private static byte AffineByMatrix(byte value)
    {
        byte result = 0;

        for (int bit = 0; bit < 8; bit++)
        {
            int coefficient =
                  ((value >> bit) & 1)
                ^ ((value >> ((bit + 4) % 8)) & 1)
                ^ ((value >> ((bit + 5) % 8)) & 1)
                ^ ((value >> ((bit + 6) % 8)) & 1)
                ^ ((value >> ((bit + 7) % 8)) & 1)
                ^ ((0x63 >> bit) & 1);

            result |= (byte)(coefficient << bit);
        }

        return result;
    }

    // ------------------------------------------------------------------
    // Раундовые преобразования
    // ------------------------------------------------------------------

    private static void SubBytes(byte[,] state, byte modulus)
    {
        (byte[] forward, _) = GetSBoxes(modulus);
        int columns = state.GetLength(1);

        for (int row = 0; row < 4; row++)
            for (int column = 0; column < columns; column++)
                state[row, column] = forward[state[row, column]];
    }

    private static void InvSubBytes(byte[,] state, byte modulus)
    {
        (_, byte[] inverse) = GetSBoxes(modulus);
        int columns = state.GetLength(1);

        for (int row = 0; row < 4; row++)
            for (int column = 0; column < columns; column++)
                state[row, column] = inverse[state[row, column]];
    }

    private static void ShiftRows(byte[,] state, int nb)
    {
        for (int row = 0; row < 4; row++)
        {
            int shift = ShiftOffset(nb, row);
            if (shift == 0)
                continue;

            var rowValues = new byte[nb];

            for (int column = 0; column < nb; column++)
                rowValues[column] = state[row, (column + shift) % nb];

            for (int column = 0; column < nb; column++)
                state[row, column] = rowValues[column];
        }
    }

    private static void InvShiftRows(byte[,] state, int nb)
    {
        for (int row = 0; row < 4; row++)
        {
            int shift = ShiftOffset(nb, row);
            if (shift == 0)
                continue;

            var rowValues = new byte[nb];

            for (int column = 0; column < nb; column++)
                rowValues[column] = state[row, (column - shift + nb) % nb];

            for (int column = 0; column < nb; column++)
                state[row, column] = rowValues[column];
        }
    }

    private static int ShiftOffset(int nb, int row) => nb switch
    {
        4 or 6 => row,
        8 => row switch { 0 => 0, 1 => 1, 2 => 3, _ => 4 },
        _ => throw new ArgumentOutOfRangeException(nameof(nb)),
    };

    private static void MixColumns(byte[,] state, int nb, byte modulus)
    {
        for (int column = 0; column < nb; column++)
        {
            byte a0 = state[0, column];
            byte a1 = state[1, column];
            byte a2 = state[2, column];
            byte a3 = state[3, column];

            state[0, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x02, modulus)
                ^ Gf256Reference.Multiply(a1, 0x03, modulus)
                ^ a2 ^ a3);

            state[1, column] = (byte)(
                a0
                ^ Gf256Reference.Multiply(a1, 0x02, modulus)
                ^ Gf256Reference.Multiply(a2, 0x03, modulus)
                ^ a3);

            state[2, column] = (byte)(
                a0 ^ a1
                ^ Gf256Reference.Multiply(a2, 0x02, modulus)
                ^ Gf256Reference.Multiply(a3, 0x03, modulus));

            state[3, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x03, modulus)
                ^ a1 ^ a2
                ^ Gf256Reference.Multiply(a3, 0x02, modulus));
        }
    }

    private static void InvMixColumns(byte[,] state, int nb, byte modulus)
    {
        for (int column = 0; column < nb; column++)
        {
            byte a0 = state[0, column];
            byte a1 = state[1, column];
            byte a2 = state[2, column];
            byte a3 = state[3, column];

            state[0, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x0E, modulus)
                ^ Gf256Reference.Multiply(a1, 0x0B, modulus)
                ^ Gf256Reference.Multiply(a2, 0x0D, modulus)
                ^ Gf256Reference.Multiply(a3, 0x09, modulus));

            state[1, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x09, modulus)
                ^ Gf256Reference.Multiply(a1, 0x0E, modulus)
                ^ Gf256Reference.Multiply(a2, 0x0B, modulus)
                ^ Gf256Reference.Multiply(a3, 0x0D, modulus));

            state[2, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x0D, modulus)
                ^ Gf256Reference.Multiply(a1, 0x09, modulus)
                ^ Gf256Reference.Multiply(a2, 0x0E, modulus)
                ^ Gf256Reference.Multiply(a3, 0x0B, modulus));

            state[3, column] = (byte)(
                Gf256Reference.Multiply(a0, 0x0B, modulus)
                ^ Gf256Reference.Multiply(a1, 0x0D, modulus)
                ^ Gf256Reference.Multiply(a2, 0x09, modulus)
                ^ Gf256Reference.Multiply(a3, 0x0E, modulus));
        }
    }

    private static void AddRoundKey(byte[,] state, byte[] roundKey, int nb)
    {
        for (int column = 0; column < nb; column++)
            for (int row = 0; row < 4; row++)
                state[row, column] ^= roundKey[4 * column + row];
    }

    // ------------------------------------------------------------------
    // Преобразование состояния
    // ------------------------------------------------------------------

    private static byte[,] ToState(byte[] block, int nb)
    {
        var state = new byte[4, nb];

        for (int column = 0; column < nb; column++)
            for (int row = 0; row < 4; row++)
                state[row, column] = block[4 * column + row];

        return state;
    }

    private static byte[] FromState(byte[,] state, int nb)
    {
        var block = new byte[4 * nb];

        for (int column = 0; column < nb; column++)
            for (int row = 0; row < 4; row++)
                block[4 * column + row] = state[row, column];

        return block;
    }

    // ------------------------------------------------------------------
    // Работа со словами
    // ------------------------------------------------------------------

    private static uint RotWord(uint word)
        => ((word << 8) | (word >> 24)) & 0xFFFFFFFFu;

    private static uint SubWord(uint word, byte[] sBox)
        => ((uint)sBox[(word >> 24) & 0xFF] << 24)
         | ((uint)sBox[(word >> 16) & 0xFF] << 16)
         | ((uint)sBox[(word >> 8) & 0xFF] << 8)
         | sBox[word & 0xFF];

    private static uint ReadBigEndian(byte[] data, int offset)
        => ((uint)data[offset] << 24)
         | ((uint)data[offset + 1] << 16)
         | ((uint)data[offset + 2] << 8)
         | data[offset + 3];

    private static void WriteBigEndian(byte[] data, int offset, uint word)
    {
        data[offset] = (byte)(word >> 24);
        data[offset + 1] = (byte)(word >> 16);
        data[offset + 2] = (byte)(word >> 8);
        data[offset + 3] = (byte)word;
    }
}
