using System.Numerics;


namespace RSA_lab.RSA.Models;

public sealed record RsaPublicKey(BigInteger E, BigInteger N);

public sealed record RsaPrivateKey(BigInteger D, BigInteger N);

public sealed record RsaKeyPair(RsaPublicKey Public, RsaPrivateKey Private, (BigInteger P, BigInteger Q)? PrimeFactors = null);