using Crypto.Core.Interfaces;
using Crypto.Core.BitOperations;

namespace Crypto.Core.Modes;

public sealed class CfbMode : IBlockCipherMode
{
    private byte[]? _iv;

    public CfbMode(int blockSize)
    {
        if (blockSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        BlockSize = blockSize;
    }

    public int BlockSize { get; }
    public bool RequiresIV => true;
    public bool CanParallelizeEncryption => false;
    public bool CanParallelizeDecryption => true;

    public void SetIV(byte[] iv)
    {
        if (iv is null) throw new ArgumentNullException(nameof(iv));
        if (iv.Length != BlockSize)
            throw new ArgumentException(
                $"IV must be exactly {BlockSize} bytes, got {iv.Length}.",
                nameof(iv));

        _iv = (byte[])iv.Clone();
    }

    public byte[] EncryptBlock(ISymmetricCipher cipher, byte[] plainBlock, CipherState state)
    {
        EnsureBlock(plainBlock);
        EnsureState(state);

        byte[] previous = state.PreviousCipher ?? _iv
            ?? throw new InvalidOperationException(
                "PreviousCipher is not set and IV was not configured.");

        byte[] keystream = cipher.EncryptBlock(previous);

        byte[] cipherBlock = BitUtils.Xor(plainBlock, keystream);

        state.PreviousCipher = (byte[])cipherBlock.Clone();

        return cipherBlock;
    }

    public byte[] DecryptBlock(ISymmetricCipher cipher, byte[] cipherBlock, CipherState state)
    {
        EnsureBlock(cipherBlock);
        EnsureState(state);

        byte[] previous = state.PreviousCipher ?? _iv
            ?? throw new InvalidOperationException(
                "PreviousCipher is not set and IV was not configured.");

        byte[] keystream = cipher.EncryptBlock(previous);

        byte[] plainBlock = BitUtils.Xor(cipherBlock, keystream);

        state.PreviousCipher = (byte[])cipherBlock.Clone();

        return plainBlock;
    }

    // ------------------------------------------------------------------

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