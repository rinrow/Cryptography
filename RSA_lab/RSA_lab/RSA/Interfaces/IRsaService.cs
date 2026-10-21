using RSA_lab.RSA.Models;

namespace RSA_lab.RSA.Interfaces;

public interface IRsaService
{
    RsaKeyPair GenerateKeyPair();

    byte[] Encrypt(byte[] data, RsaPublicKey publicKey);

    byte[] Decrypt(byte[] data, RsaPrivateKey privateKey);
}