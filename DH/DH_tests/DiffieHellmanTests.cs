using System.Numerics;
using DH.Core;
using DH.DiffieHellman;

namespace DH_tests;

[TestClass]
public sealed class DiffieHellmanTests
{
    private static DiffieHellmanParameters _parameters = null!;

    [ClassInitialize]
    public static void ClassInitialize(TestContext context)
    {
        _parameters = DiffieHellmanParameters.Generate(64);
    }

    [TestMethod]
    public void GeneratedParameters_AreValidSafePrimeAndGenerator()
    {
        BigInteger p = _parameters.P;
        BigInteger q = (p - BigInteger.One) / 2;
        BigInteger g = _parameters.G;

        Assert.IsTrue(Primality.IsPrime(p), "p должно быть простым.");
        Assert.IsTrue(Primality.IsPrime(q), "q = (p - 1) / 2 должно быть простым.");
        Assert.AreEqual(BigInteger.One, IntegerMath.Gcd(g, p));
        Assert.AreEqual(BigInteger.One, BigInteger.ModPow(g, p - BigInteger.One, p));
        Assert.AreNotEqual(BigInteger.One, BigInteger.ModPow(g, q, p));
    }

    [TestMethod]
    public void AliceAndBob_ComputeSameSharedSecret()
    {
        var alice = new DiffieHellmanParty("Алиса", _parameters.P, _parameters.G);
        var bob = new DiffieHellmanParty("Боб", _parameters.P, _parameters.G);

        BigInteger aliceSecret = alice.ComputeSharedSecret(bob.PublicKey);
        BigInteger bobSecret = bob.ComputeSharedSecret(alice.PublicKey);

        Assert.AreEqual(aliceSecret, bobSecret);
        Assert.AreNotEqual(BigInteger.One, aliceSecret);
    }

    [TestMethod]
    public void DifferentPrivateKeys_ProduceDifferentSharedSecrets()
    {
        BigInteger p = _parameters.P;
        BigInteger g = _parameters.G;

        var alice1 = new DiffieHellmanParty("Алиса-1", p, g, new BigInteger(3));
        var alice2 = new DiffieHellmanParty("Алиса-2", p, g, new BigInteger(4));
        var bob = new DiffieHellmanParty("Боб", p, g, new BigInteger(5));

        BigInteger secret1 = alice1.ComputeSharedSecret(bob.PublicKey);
        BigInteger secret2 = alice2.ComputeSharedSecret(bob.PublicKey);

        Assert.AreNotEqual(secret1, secret2);
    }

    [TestMethod]
    public void ExplicitPrivateKeys_ProduceExpectedPublicAndSharedValues()
    {
        BigInteger p = _parameters.P;
        BigInteger g = _parameters.G;

        var alice = new DiffieHellmanParty("Алиса", p, g, new BigInteger(7));
        var bob = new DiffieHellmanParty("Боб", p, g, new BigInteger(11));

        Assert.AreEqual(BigInteger.ModPow(g, 7, p), alice.PublicKey);
        Assert.AreEqual(BigInteger.ModPow(g, 11, p), bob.PublicKey);

        BigInteger expected = BigInteger.ModPow(g, 7 * 11, p);
        Assert.AreEqual(expected, alice.ComputeSharedSecret(bob.PublicKey));
        Assert.AreEqual(expected, bob.ComputeSharedSecret(alice.PublicKey));
    }
}
