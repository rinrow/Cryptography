using Crypto.Core.Context;
using Crypto.Core.Enums;
using Crypto.Core.Interfaces;
using Crypto.Rijndael;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Implementations;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class RijndaelCipherTests
{
    private const byte AesModulus = 0x1B;

    private static readonly int[] Sizes = [128, 192, 256];

    /// <summary>Блок из FIPS-197, приложение B/C.</summary>
    private static readonly byte[] FipsPlaintext =
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
         0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

    // ------------------------------------------------------------------
    // Известные векторы FIPS-197 (блок 128 бит)
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(128, "69C4E0D86A7B0430D8CDB78070B4C55A")]
    [DataRow(192, "DDA97CA4864CDFE06EAF70A0EC0D7191")]
    [DataRow(256, "8EA2B7CA516745BFEAFC49904B496089")]
    public void EncryptBlock_Fips197Vector(int keyBits, string expectedHex)
    {
        var cipher = new RijndaelCipher(128, keyBits);
        cipher.SetKey(CreateSequentialKey(keyBits));

        byte[] actual = cipher.EncryptBlock(FipsPlaintext);

        CollectionAssert.AreEqual(Convert.FromHexString(expectedHex), actual,
            $"AES-{keyBits}");
    }

    [TestMethod]
    [DataRow(128, "69C4E0D86A7B0430D8CDB78070B4C55A")]
    [DataRow(192, "DDA97CA4864CDFE06EAF70A0EC0D7191")]
    [DataRow(256, "8EA2B7CA516745BFEAFC49904B496089")]
    public void DecryptBlock_Fips197Vector(int keyBits, string cipherHex)
    {
        var cipher = new RijndaelCipher(128, keyBits);
        cipher.SetKey(CreateSequentialKey(keyBits));

        byte[] actual = cipher.DecryptBlock(Convert.FromHexString(cipherHex));

        CollectionAssert.AreEqual(FipsPlaintext, actual, $"AES-{keyBits}");
    }

    // ------------------------------------------------------------------
    // Все комбинации размеров блока и ключа
    // ------------------------------------------------------------------

    [TestMethod]
    public void RoundTrip_AllSizeCombinations()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                var cipher = new RijndaelCipher(blockBits, keyBits);
                cipher.SetKey(CreateKey(keyBits, seed: blockBits + keyBits));

                for (int sample = 0; sample < 5; sample++)
                {
                    byte[] plaintext = CreateBlock(blockBits / 8, seed: sample + 1);

                    byte[] ciphertext = cipher.EncryptBlock(plaintext);
                    byte[] decrypted = cipher.DecryptBlock(ciphertext);

                    CollectionAssert.AreEqual(plaintext, decrypted,
                        $"block = {blockBits}, key = {keyBits}, sample = {sample}");
                }
            }
        }
    }

    [TestMethod]
    public void Encryption_MatchesReference_ForAllSizeCombinations()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                var cipher = new RijndaelCipher(blockBits, keyBits);
                byte[] key = CreateKey(keyBits, seed: 100 + blockBits + keyBits);
                cipher.SetKey(key);

                byte[][] referenceKeys = RijndaelReference.ExpandKey(
                    key, blockBits / 8, keyBits / 8, AesModulus);

                for (int sample = 0; sample < 5; sample++)
                {
                    byte[] plaintext = CreateBlock(blockBits / 8, seed: 200 + sample);

                    byte[] actual = cipher.EncryptBlock(plaintext);
                    byte[] expected = RijndaelReference.Encrypt(
                        plaintext, referenceKeys, blockBits / 8, AesModulus);

                    CollectionAssert.AreEqual(expected, actual,
                        $"block = {blockBits}, key = {keyBits}, sample = {sample}");
                }
            }
        }
    }

    [TestMethod]
    public void Decryption_MatchesReference_ForAllSizeCombinations()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                var cipher = new RijndaelCipher(blockBits, keyBits);
                byte[] key = CreateKey(keyBits, seed: 300 + blockBits + keyBits);
                cipher.SetKey(key);

                byte[][] referenceKeys = RijndaelReference.ExpandKey(
                    key, blockBits / 8, keyBits / 8, AesModulus);

                for (int sample = 0; sample < 5; sample++)
                {
                    byte[] ciphertext = CreateBlock(blockBits / 8, seed: 400 + sample);

                    byte[] actual = cipher.DecryptBlock(ciphertext);
                    byte[] expected = RijndaelReference.Decrypt(
                        ciphertext, referenceKeys, blockBits / 8, AesModulus);

                    CollectionAssert.AreEqual(expected, actual,
                        $"block = {blockBits}, key = {keyBits}, sample = {sample}");
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Переиспользование раундовых ключей
    // ------------------------------------------------------------------

    [TestMethod]
    public void ExpandKey_CanBeReusedAcrossManyBlocks()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                byte[] key = CreateKey(keyBits, seed: 500 + blockBits + keyBits);
                var expansion = new RijndaelKeyExpansion(blockBits, keyBits);
                byte[][] roundKeys = expansion.ExpandKey(key);

                var cipher = new RijndaelCipher(blockBits, keyBits);
                cipher.SetKey(key);

                for (int sample = 0; sample < 8; sample++)
                {
                    byte[] plaintext = CreateBlock(blockBits / 8, seed: 600 + sample);

                    byte[] withExplicitKeys = cipher.EncryptBlock(plaintext, roundKeys);
                    byte[] withStoredKeys = cipher.EncryptBlock(plaintext);

                    CollectionAssert.AreEqual(withStoredKeys, withExplicitKeys,
                        $"block = {blockBits}, key = {keyBits}, sample = {sample}");

                    CollectionAssert.AreEqual(
                        plaintext,
                        cipher.DecryptBlock(withExplicitKeys, roundKeys),
                        $"block = {blockBits}, key = {keyBits}, sample = {sample}");
                }
            }
        }
    }

    [TestMethod]
    public void RoundKeys_CanBeSharedBetweenCipherInstances()
    {
        byte[] key = CreateKey(192, seed: 700);
        var expansion = new RijndaelKeyExpansion(256, 192);
        byte[][] roundKeys = expansion.ExpandKey(key);

        var first = new RijndaelCipher(256, 192);
        first.SetRoundKeys(roundKeys);

        var second = new RijndaelCipher(256, 192);
        second.SetKey(key);

        byte[] plaintext = CreateBlock(32, seed: 701);

        byte[] firstResult = first.EncryptBlock(plaintext);
        byte[] secondResult = second.EncryptBlock(plaintext);

        CollectionAssert.AreEqual(secondResult, firstResult);
        CollectionAssert.AreEqual(plaintext, first.DecryptBlock(firstResult));
    }

    [TestMethod]
    public void ExplicitRoundKeys_DoNotRequireSetKey()
    {
        byte[] key = CreateKey(128, seed: 702);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128).ExpandKey(key);

        var cipher = new RijndaelCipher(128, 128);
        byte[] plaintext = CreateBlock(16, seed: 703);

        byte[] ciphertext = cipher.EncryptBlock(plaintext, roundKeys);

        CollectionAssert.AreEqual(plaintext, cipher.DecryptBlock(ciphertext, roundKeys));
    }

    [TestMethod]
    public void Encryption_DoesNotMutateRoundKeys()
    {
        byte[] key = CreateKey(128, seed: 704);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128).ExpandKey(key);
        byte[][] snapshot = roundKeys.Select(roundKey => (byte[])roundKey.Clone()).ToArray();

        var cipher = new RijndaelCipher(128, 128);
        byte[] plaintext = CreateBlock(16, seed: 705);

        _ = cipher.EncryptBlock(plaintext, roundKeys);
        _ = cipher.DecryptBlock(plaintext, roundKeys);

        for (int round = 0; round < roundKeys.Length; round++)
            CollectionAssert.AreEqual(snapshot[round], roundKeys[round], $"round = {round}");
    }

    [TestMethod]
    public void SetRoundKeys_ClonesKeys()
    {
        byte[] key = CreateKey(128, seed: 706);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128).ExpandKey(key);

        var cipher = new RijndaelCipher(128, 128);
        cipher.SetRoundKeys(roundKeys);

        byte[] plaintext = CreateBlock(16, seed: 707);
        byte[] before = cipher.EncryptBlock(plaintext);

        roundKeys[0][0] ^= 0xFF;
        roundKeys[5][5] ^= 0xFF;

        byte[] after = cipher.EncryptBlock(plaintext);

        CollectionAssert.AreEqual(before, after,
            "шифр должен хранить собственную копию раундовых ключей");
    }

    [TestMethod]
    public void SetKey_CanBeReplaced()
    {
        var cipher = new RijndaelCipher(128, 128);
        byte[] plaintext = CreateBlock(16, seed: 708);

        cipher.SetKey(CreateKey(128, seed: 709));
        byte[] first = cipher.EncryptBlock(plaintext);

        cipher.SetKey(CreateKey(128, seed: 710));
        byte[] second = cipher.EncryptBlock(plaintext);

        CollectionAssert.AreNotEqual(first, second);
        CollectionAssert.AreEqual(plaintext, cipher.DecryptBlock(second));
    }

    [TestMethod]
    public void DifferentKeys_ProduceDifferentCiphertexts()
    {
        byte[] plaintext = CreateBlock(16, seed: 711);

        var first = new RijndaelCipher(128, 128);
        first.SetKey(CreateKey(128, seed: 712));

        var second = new RijndaelCipher(128, 128);
        second.SetKey(CreateKey(128, seed: 713));

        CollectionAssert.AreNotEqual(
            first.EncryptBlock(plaintext),
            second.EncryptBlock(plaintext));
    }

    [TestMethod]
    public void Encryption_IsDeterministic()
    {
        var cipher = new RijndaelCipher(128, 128);
        cipher.SetKey(CreateKey(128, seed: 714));
        byte[] plaintext = CreateBlock(16, seed: 715);

        byte[] first = cipher.EncryptBlock(plaintext);
        byte[] second = cipher.EncryptBlock(plaintext);

        CollectionAssert.AreEqual(first, second);
    }

    [TestMethod]
    public void Encryption_DoesNotMutateInputBlock()
    {
        var cipher = new RijndaelCipher(256, 256);
        cipher.SetKey(CreateKey(256, seed: 716));
        byte[] plaintext = CreateBlock(32, seed: 717);
        byte[] snapshot = (byte[])plaintext.Clone();

        _ = cipher.EncryptBlock(plaintext);

        CollectionAssert.AreEqual(snapshot, plaintext);
    }

    // ------------------------------------------------------------------
    // Настройка модуля GF(2^8)
    // ------------------------------------------------------------------

    [TestMethod]
    public void CustomModulus_ChangesCiphertext_ButKeepsRoundTrip()
    {
        byte[] key = CreateKey(128, seed: 718);
        byte[] plaintext = CreateBlock(16, seed: 719);

        var aes = new RijndaelCipher(128, 128, AesModulus);
        aes.SetKey(key);

        var other = new RijndaelCipher(128, 128, 0x1D);
        other.SetKey(key);

        byte[] aesCiphertext = aes.EncryptBlock(plaintext);
        byte[] otherCiphertext = other.EncryptBlock(plaintext);

        CollectionAssert.AreNotEqual(aesCiphertext, otherCiphertext);
        CollectionAssert.AreEqual(plaintext, other.DecryptBlock(otherCiphertext));
    }

    [TestMethod]
    public void CustomModulus_MatchesReference()
    {
        const byte modulus = 0x1D;
        byte[] key = CreateKey(192, seed: 720);
        byte[] plaintext = CreateBlock(24, seed: 721);

        var cipher = new RijndaelCipher(192, 192, modulus);
        cipher.SetKey(key);

        byte[][] referenceKeys = RijndaelReference.ExpandKey(key, 24, 24, modulus);
        byte[] expected = RijndaelReference.Encrypt(plaintext, referenceKeys, 24, modulus);

        CollectionAssert.AreEqual(expected, cipher.EncryptBlock(plaintext));
    }

    [TestMethod]
    public void CustomGfService_IsUsed()
    {
        var spy = new SpyGf256Service(new Gf256Service());
        var cipher = new RijndaelCipher(128, 128, AesModulus, spy);
        cipher.SetKey(CreateKey(128, seed: 722));

        Assert.AreEqual(255, spy.InverseCalls);
        Assert.IsGreaterThan(0, spy.MultiplyCalls);

        _ = cipher.EncryptBlock(CreateBlock(16, seed: 723));

        Assert.IsGreaterThan(0, spy.MultiplyCalls);
    }

    // ------------------------------------------------------------------
    // Отложенная инициализация S-матриц
    // ------------------------------------------------------------------

    [TestMethod]
    public void Construction_DoesNotBuildSBoxes()
    {
        var cipher = new RijndaelCipher(128, 128);

        Assert.IsFalse(cipher.SBoxes.IsForwardInitialized);
        Assert.IsFalse(cipher.SBoxes.IsInverseInitialized);
    }

    [TestMethod]
    public void SetKey_BuildsForwardSBoxOnly()
    {
        var cipher = new RijndaelCipher(128, 128);
        cipher.SetKey(CreateKey(128, seed: 724));

        Assert.IsTrue(cipher.SBoxes.IsForwardInitialized);
        Assert.IsFalse(cipher.SBoxes.IsInverseInitialized);
    }

    [TestMethod]
    public void Encryption_BuildsForwardSBoxOnly()
    {
        byte[] key = CreateKey(128, seed: 725);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128).ExpandKey(key);

        var cipher = new RijndaelCipher(128, 128);
        cipher.SetRoundKeys(roundKeys);

        _ = cipher.EncryptBlock(CreateBlock(16, seed: 726));

        Assert.IsTrue(cipher.SBoxes.IsForwardInitialized);
        Assert.IsFalse(cipher.SBoxes.IsInverseInitialized);
    }

    [TestMethod]
    public void Decryption_BuildsInverseSBoxOnly()
    {
        byte[] key = CreateKey(128, seed: 727);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128).ExpandKey(key);

        var cipher = new RijndaelCipher(128, 128);
        cipher.SetRoundKeys(roundKeys);

        Assert.IsFalse(cipher.SBoxes.IsForwardInitialized);

        _ = cipher.DecryptBlock(CreateBlock(16, seed: 728));

        Assert.IsTrue(cipher.SBoxes.IsInverseInitialized);
        Assert.IsFalse(cipher.SBoxes.IsForwardInitialized);
    }

    // ------------------------------------------------------------------
    // Свойства
    // ------------------------------------------------------------------

    [TestMethod]
    public void Properties_ReflectConfiguredSizes()
    {
        var cipher = new RijndaelCipher(192, 256, 0x1D);

        Assert.AreEqual(24, cipher.BlockSizeBytes);
        Assert.AreEqual(32, cipher.KeySizeBytes);
        Assert.AreEqual(14, cipher.Rounds);
        Assert.AreEqual((byte)0x1D, cipher.Modulus);
        Assert.AreEqual((byte)0x1D, cipher.SBoxes.Modulus);
    }

    [TestMethod]
    public void Cipher_IsUsableThroughISymmetricCipher()
    {
        ISymmetricCipher cipher = new RijndaelCipher(128, 128);
        cipher.SetKey(CreateSequentialKey(128));

        byte[] ciphertext = cipher.EncryptBlock(FipsPlaintext);

        Assert.AreEqual("69C4E0D86A7B0430D8CDB78070B4C55A",
            Convert.ToHexString(ciphertext));
        CollectionAssert.AreEqual(FipsPlaintext, cipher.DecryptBlock(ciphertext));
    }

    // ------------------------------------------------------------------
    // Лавинный эффект (косвенная проверка качества раундов)
    // ------------------------------------------------------------------

    [TestMethod]
    public void SingleBitChange_FlipsAboutHalfOfCiphertextBits()
    {
        var cipher = new RijndaelCipher(128, 128);
        cipher.SetKey(CreateKey(128, seed: 729));

        int totalDifferences = 0;

        for (int sample = 0; sample < 16; sample++)
        {
            byte[] plaintext = CreateBlock(16, seed: 730 + sample);
            byte[] modified = (byte[])plaintext.Clone();
            modified[sample % 16] ^= (byte)(1 << (sample % 8));

            byte[] first = cipher.EncryptBlock(plaintext);
            byte[] second = cipher.EncryptBlock(modified);

            totalDifferences += first.Zip(second, (a, b) => System.Numerics.BitOperations.PopCount((uint)(a ^ b))).Sum();
        }

        double average = totalDifferences / 16.0;

        Assert.IsGreaterThanOrEqualTo(32.0, average,
            $"среднее число изменённых бит слишком мало: {average}");
    }

    // ------------------------------------------------------------------
    // Интеграция с SymmetricCipherContext
    // ------------------------------------------------------------------

    [TestMethod]
    public void Context_EcbRoundTrip_ForAllBlockSizes()
    {
        byte[] data = CreateData(1000, seed: 731);

        foreach (int blockBits in Sizes)
        {
            var cipher = new RijndaelCipher(blockBits, 256);
            cipher.SetKey(CreateKey(256, seed: 732 + blockBits));

            var context = new SymmetricCipherContext(
                cipher, CipherMode.ECB, PaddingMode.Pkcs7);

            byte[] encrypted = context.Encrypt(data);
            byte[] decrypted = context.Decrypt(encrypted);

            CollectionAssert.AreEqual(data, decrypted, $"block = {blockBits}");
        }
    }

    [TestMethod]
    public void Context_CbcRoundTrip_ForAllBlockSizes()
    {
        byte[] data = CreateData(700, seed: 733);

        foreach (int blockBits in Sizes)
        {
            int blockBytes = blockBits / 8;
            var cipher = new RijndaelCipher(blockBits, 192);
            cipher.SetKey(CreateKey(192, seed: 734 + blockBits));

            var context = new SymmetricCipherContext(
                cipher,
                CipherMode.CBC,
                PaddingMode.Pkcs7,
                CreateBlock(blockBytes, seed: 735 + blockBits));

            byte[] encrypted = context.Encrypt(data);
            byte[] decrypted = context.Decrypt(encrypted);

            CollectionAssert.AreEqual(data, decrypted, $"block = {blockBits}");
        }
    }

    [TestMethod]
    public void Context_Ecb_UsesConfiguredBlockSize()
    {
        var cipher = new RijndaelCipher(256, 128);
        cipher.SetKey(CreateKey(128, seed: 736));

        var context = new SymmetricCipherContext(
            cipher, CipherMode.ECB, PaddingMode.Zeros);

        byte[] encrypted = context.Encrypt(new byte[10]);

        Assert.HasCount(32, encrypted);
    }

    // ------------------------------------------------------------------
    // Ошибки
    // ------------------------------------------------------------------

    [TestMethod]
    public void EncryptBlock_WithoutKey_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);

        Assert.Throws<InvalidOperationException>(
            () => cipher.EncryptBlock(CreateBlock(16, seed: 737)));
        Assert.Throws<InvalidOperationException>(
            () => cipher.DecryptBlock(CreateBlock(16, seed: 738)));
    }

    [TestMethod]
    public void SetKey_Null_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);

        Assert.Throws<ArgumentNullException>(() => cipher.SetKey(null!));
    }

    [TestMethod]
    public void SetKey_WrongLength_Throws()
    {
        var cipher = new RijndaelCipher(128, 192);

        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[16]));
        Assert.Throws<ArgumentException>(() => cipher.SetKey(new byte[32]));
    }

    [TestMethod]
    public void EncryptBlock_NullBlock_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);
        cipher.SetKey(CreateKey(128, seed: 739));

        Assert.Throws<ArgumentNullException>(() => cipher.EncryptBlock(null!));
        Assert.Throws<ArgumentNullException>(() => cipher.DecryptBlock(null!));
    }

    [TestMethod]
    public void EncryptBlock_WrongBlockLength_Throws()
    {
        var cipher = new RijndaelCipher(192, 128);
        cipher.SetKey(CreateKey(128, seed: 740));

        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[16]));
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[25]));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(new byte[16]));
    }

    [TestMethod]
    public void SetRoundKeys_Null_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);

        Assert.Throws<ArgumentNullException>(() => cipher.SetRoundKeys(null!));
    }

    [TestMethod]
    public void SetRoundKeys_WrongCount_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128)
            .ExpandKey(CreateKey(128, seed: 741));

        Assert.Throws<ArgumentException>(
            () => cipher.SetRoundKeys(roundKeys.Take(10).ToArray()));
        Assert.Throws<ArgumentException>(
            () => cipher.SetRoundKeys([.. roundKeys, new byte[16]]));
    }

    [TestMethod]
    public void SetRoundKeys_NullEntry_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128)
            .ExpandKey(CreateKey(128, seed: 742));
        roundKeys[4] = null!;

        Assert.Throws<ArgumentException>(() => cipher.SetRoundKeys(roundKeys));
    }

    [TestMethod]
    public void SetRoundKeys_WrongEntryLength_Throws()
    {
        var cipher = new RijndaelCipher(128, 128);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128)
            .ExpandKey(CreateKey(128, seed: 743));
        roundKeys[7] = new byte[15];

        Assert.Throws<ArgumentException>(() => cipher.SetRoundKeys(roundKeys));
    }

    [TestMethod]
    public void ExplicitRoundKeys_FromOtherBlockSize_Throw()
    {
        var cipher = new RijndaelCipher(256, 128);
        byte[][] roundKeys = new RijndaelKeyExpansion(128, 128)
            .ExpandKey(CreateKey(128, seed: 744));

        Assert.Throws<ArgumentException>(
            () => cipher.EncryptBlock(new byte[32], roundKeys));
    }

    [TestMethod]
    public void Constructor_InvalidBlockSize_Throws()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelCipher(64, 128));
        Assert.Throws<ArgumentException>(() => new RijndaelCipher(512, 128));
    }

    [TestMethod]
    public void Constructor_InvalidKeySize_Throws()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelCipher(128, 64));
        Assert.Throws<ArgumentException>(() => new RijndaelCipher(128, 512));
    }

    [TestMethod]
    public void Constructor_ReducibleModulus_Throws()
    {
        Assert.Throws<ReducibleModulusException>(
            () => new RijndaelCipher(128, 128, modulus: 0x01));
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private static byte[] CreateSequentialKey(int keyBits)
    {
        var key = new byte[keyBits / 8];

        for (int i = 0; i < key.Length; i++)
            key[i] = (byte)i;

        return key;
    }

    private static byte[] CreateKey(int keyBits, int seed)
        => CreateBlock(keyBits / 8, seed);

    private static byte[] CreateBlock(int length, int seed)
    {
        var block = new byte[length];
        uint value = (uint)seed * 2654435761u + 1u;

        for (int i = 0; i < length; i++)
        {
            value = value * 1664525u + 1013904223u;
            block[i] = (byte)(value >> 24);
        }

        return block;
    }

    private static byte[] CreateData(int length, int seed)
    {
        var data = new byte[length];
        uint value = (uint)seed * 2246822519u + 7u;

        for (int i = 0; i < length; i++)
        {
            value = value * 1664525u + 1013904223u;
            data[i] = (byte)(value >> 24);
        }

        return data;
    }
}
