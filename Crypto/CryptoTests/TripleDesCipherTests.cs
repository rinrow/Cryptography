using Crypto.DES;
using Crypto.TripleDES;

namespace Crypto.Tests;

[TestClass]
public class TripleDesCipherTests
{
    [TestMethod]
    public void RoundTrip_SingleBlock()
    {
        var des3 = new TripleDesCipher();
        des3.SetKey(new byte[24]);

        byte[] plaintext = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
        byte[] ciphertext = des3.EncryptBlock(plaintext);
        byte[] decrypted = des3.DecryptBlock(ciphertext);

        CollectionAssert.AreEqual(plaintext, decrypted);
    }

    [TestMethod]
    public void AllKeysEqual_ReducesToDes()
    {
        // Если K1 = K2 = K3, то 3DES = DES.
        byte[] key = new byte[24];
        for (int i = 0; i < 24; i++) key[i] = (byte)(i % 8);

        byte[] k123 = new byte[8];
        Array.Copy(key, 0, k123, 0, 8);

        var des3 = new TripleDesCipher();
        des3.SetKey(key);

        var des = new DesCipher();
        des.SetKey(k123);

        byte[] plaintext = { 1, 2, 3, 4, 5, 6, 7, 8 };

        CollectionAssert.AreEqual(
            des.EncryptBlock(plaintext),
            des3.EncryptBlock(plaintext),
            "3DES с K1=K2=K3 должен совпадать с DES");
    }

    [TestMethod]
    public void WrongKeySize_Throws()
    {
        var des3 = new TripleDesCipher();

        Assert.Throws<ArgumentException>(() =>
            des3.SetKey(new byte[16]));
    }

    [TestMethod]
    public void RoundTrip_ManyBlocks()
    {
        var des3 = new TripleDesCipher();
        byte[] key = new byte[24];
        new Random(42).NextBytes(key);
        des3.SetKey(key);

        for (int i = 0; i < 100; i++)
        {
            byte[] plaintext = new byte[8];
            new Random(i).NextBytes(plaintext);

            byte[] ct = des3.EncryptBlock(plaintext);
            byte[] pt = des3.DecryptBlock(ct);

            CollectionAssert.AreEqual(plaintext, pt);
        }
    }
}