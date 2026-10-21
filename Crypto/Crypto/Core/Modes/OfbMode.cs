using Crypto.Core.Interfaces;
using Crypto.Core.BitOperations;

namespace Crypto.Core.Modes;

public sealed class OfbMode : IBlockCipherMode
{
    private byte[]? _iv;

    public OfbMode(int blockSize)
    {
        if (blockSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize));
        BlockSize = blockSize;
    }

    public int BlockSize { get; }
    public bool RequiresIV => true;
    public bool CanParallelizeEncryption => false;
    public bool CanParallelizeDecryption => false;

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

        byte[] previousO = state.PreviousCipher ?? _iv
            ?? throw new InvalidOperationException(
                "PreviousCipher is not set and IV was not configured.");

        byte[] keystream = cipher.EncryptBlock(previousO);

        // C_i = P_i XOR O_i
        byte[] cipherBlock = BitUtils.Xor(plainBlock, keystream);

        state.PreviousCipher = keystream;

        return cipherBlock;
    }

    public byte[] DecryptBlock(ISymmetricCipher cipher, byte[] cipherBlock, CipherState state)
    {
        // OFB симметричен: дешифрование = шифрование.
        return EncryptBlock(cipher, cipherBlock, state);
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