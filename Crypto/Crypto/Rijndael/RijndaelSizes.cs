namespace Crypto.Rijndael;

/// <summary>
/// Общие проверки и вычисления размеров Rijndael.
/// </summary>
internal static class RijndaelSizes
{
    /// <summary>Переводит размер в битах (128/192/256) в байты.</summary>
    public static int ToBytes(int bits, string parameterName)
    {
        if (bits is not (128 or 192 or 256))
            throw new ArgumentException(
                $"Размер должен быть 128, 192 или 256 бит, получено {bits}.", parameterName);

        return bits / 8;
    }

    /// <summary>Число раундов: Nr = max(Nb, Nk) + 6.</summary>
    public static int Rounds(int blockSizeBytes, int keySizeBytes)
        => Math.Max(blockSizeBytes, keySizeBytes) / 4 + 6;

    /// <summary>Величины сдвига строк для числа столбцов Nb = 4, 6, 8.</summary>
    public static ReadOnlySpan<int> ShiftOffsets(int columns) => columns switch
    {
        4 => [0, 1, 2, 3],
        6 => [0, 1, 2, 3],
        8 => [0, 1, 3, 4],
        _ => throw new ArgumentOutOfRangeException(nameof(columns), columns, "Nb должен быть 4, 6 или 8."),
    };
}
