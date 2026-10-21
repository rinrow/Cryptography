using RSA_lab.RSA.Models;

namespace RSA_lab.RSA.Interfaces;

public interface IRsaKeyGenerator
{
    RsaKeyPair Generate();
}