using Crypto.Core.Interfaces;
using Crypto.Core.BitOperations;

namespace Crypto.Core.Modes;

public sealed class RandomDeltaMode : IBlockCipherMode
{
    private byte[]? _iv;     
    private byte[]? _delta;   

    public RandomDeltaMode(int blockSize)
    {
        if (blockSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        if (blockSize % 2 != 0)
            throw new ArgumentException(
                "Block size must be even for Random Delta " +
                "(IV split into two equal halves).",
                nameof(blockSize));

        BlockSize = blockSize;
        HalfSize = blockSize / 2;
    }

    public int BlockSize { get; }

    public int HalfSize { get; }

    public bool RequiresIV => true;
    public bool CanParallelizeEncryption => true;
    public bool CanParallelizeDecryption => true;

    public void SetIV(byte[] iv)
    {
        if (iv is null) throw new ArgumentNullException(nameof(iv));
        if (iv.Length != BlockSize)
            throw new ArgumentException(
                $"IV must be exactly {BlockSize} bytes, got {iv.Length}.",
                nameof(iv));

        _iv = new byte[HalfSize];
        _delta = new byte[HalfSize];
        Buffer.BlockCopy(iv, 0, _iv, 0, HalfSize);
        Buffer.BlockCopy(iv, HalfSize, _delta, 0, HalfSize);
    }

    public byte[] EncryptBlock(ISymmetricCipher cipher, byte[] plainBlock, CipherState state)
    {
        EnsureBlock(plainBlock);
        EnsureState(state);

        byte[] counterBlock = BuildCounterBlock(state.Counter);
        byte[] keystream = cipher.EncryptBlock(counterBlock);
        byte[] cipherBlock = BitUtils.Xor(plainBlock, keystream);

        state.Counter++;
        return cipherBlock;
    }

    public byte[] DecryptBlock(ISymmetricCipher cipher, byte[] cipherBlock, CipherState state)
    {
        return EncryptBlock(cipher, cipherBlock, state);
    }

    private byte[] BuildCounterBlock(long i)
    {
        if (_iv is null || _delta is null)
            throw new InvalidOperationException(
                "IV is not set. Call SetIV before EncryptBlock/DecryptBlock.");

        if (i < 0)
            throw new ArgumentOutOfRangeException(nameof(i));

        byte[] counter = new byte[BlockSize];

        Buffer.BlockCopy(_iv, 0, counter, 0, HalfSize);

        byte[] deltaXi = MultiplyByLong(_delta, i, BlockSize);

        AddInPlace(counter, deltaXi);

        return counter;
    }

    private static byte[] MultiplyByLong(byte[] bigEndianValue, long multiplier, int resultSize)
    {

        byte[] littleValue = Reverse(bigEndianValue);

        byte[] product = new byte[resultSize];

        long carry = 0;
        for (int i = 0; i < littleValue.Length; i++)
        {
            long cur = (long)littleValue[i] * multiplier + carry;
            if (i < resultSize)
                product[i] = (byte)(cur & 0xFF);
            carry = cur >> 8;
        }

        int idx = littleValue.Length;
        while (carry > 0 && idx < resultSize)
        {
            product[idx] = (byte)(carry & 0xFF);
            carry >>= 8;
            idx++;
        }

        return Reverse(product);
    }

    private static void AddInPlace(byte[] a, byte[] b)
    {
        int carry = 0;
        for (int i = a.Length - 1; i >= 0; i--)
        {
            int sum = a[i] + b[i] + carry;
            a[i] = (byte)(sum & 0xFF);
            carry = sum >> 8;
        }
    }

    private static byte[] Reverse(byte[] src)
    {
        byte[] result = new byte[src.Length];
        for (int i = 0; i < src.Length; i++)
            result[i] = src[src.Length - 1 - i];
        return result;
    }

    private void EnsureBlock(byte[] block)
    {
        if (block is null) throw new ArgumentNullException(nameof(block));
        if (block.Length != BlockSize)
            throw new ArgumentException(
                $"Block must be exactly {BlockSize} bytes, got {block.Length}.",
                nameof(block));
    }

    private void EnsureState(CipherState state)
    {
        if (state is null) throw new ArgumentNullException(nameof(state));
    }
}