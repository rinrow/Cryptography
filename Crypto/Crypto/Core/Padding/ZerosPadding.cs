namespace Crypto.Core.Padding;

public sealed class ZerosPadding : IPadding
{
    public ZerosPadding(int blockSize)
    {
        if (blockSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize));

        BlockSize = blockSize;
    }

    public int BlockSize { get; }

    public byte[] Pad(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));

        int remainder = data.Length % BlockSize;
        if (remainder == 0)
        {
            // Уже кратно — набивка не нужна.
            return (byte[])data.Clone();
        }

        int padLength = BlockSize - remainder;
        byte[] result = new byte[data.Length + padLength];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);
        // Остальные байты уже 0 по умолчанию.

        return result;
    }

    public byte[] Unpad(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));

        if (data.Length == 0 || data.Length % BlockSize != 0)
            throw new ArgumentException(
                $"Padded data length must be a positive multiple of {BlockSize}.",
                nameof(data));

        int end = data.Length;
        int cnt = 0;
        while (end > 0 && data[end - 1] == 0 && cnt < 7)
        {
            end--;
            cnt++;
        }

        byte[] result = new byte[end];
        Buffer.BlockCopy(data, 0, result, 0, end);
        return result;
    }
}