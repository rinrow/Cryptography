using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;

namespace RSA_lab.Services.Interfaces;

public interface IModPowService
{
    /// <summary>Возведение в степень по модулю: base^exponent mod modulus.</summary>
    BigInteger PowMod(BigInteger baseValue, BigInteger exponent, BigInteger modulus);
}
