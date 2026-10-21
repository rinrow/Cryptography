using System;
using System.Collections.Generic;
using System.Text;

namespace Crypto.Core.Interfaces
{
    public interface IRoundFunction
    {
        byte[] Transform(byte[] block, byte[] roundKey);
    }
}
