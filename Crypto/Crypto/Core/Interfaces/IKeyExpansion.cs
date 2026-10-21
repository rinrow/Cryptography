using System;
using System.Collections.Generic;
using System.Text;

namespace Crypto.Core.Interfaces
{
    public interface IKeyExpansion
    {
        byte[][] ExpandKey(byte[] key);
    }
}
