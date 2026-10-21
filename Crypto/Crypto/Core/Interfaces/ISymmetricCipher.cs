using System;
using System.Collections.Generic;
using System.Text;

namespace Crypto.Core.Interfaces
{
    public interface ISymmetricCipher
    {
        void SetKey(byte[] key);

        byte[] EncryptBlock(byte[] block);

        byte[] DecryptBlock(byte[] block);
    }
}
