using Crypto.Core.Interfaces;
using Crypto.Core.Modes;

public interface IBlockCipherMode
{
    int BlockSize { get; }
    bool RequiresIV { get; }

    bool CanParallelizeEncryption { get; }

    bool CanParallelizeDecryption { get; }

    void SetIV(byte[] iv);

    byte[] EncryptBlock(ISymmetricCipher cipher, byte[] plainBlock, CipherState state);
    byte[] DecryptBlock(ISymmetricCipher cipher, byte[] cipherBlock, CipherState state);
}