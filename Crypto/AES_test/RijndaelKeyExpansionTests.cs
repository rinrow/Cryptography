using Crypto.Rijndael;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Implementations;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class RijndaelKeyExpansionTests
{
    private const byte AesModulus = 0x1B;

    /// <summary>Ключ из FIPS-197, приложение A.1.</summary>
    private static readonly byte[] Aes128Key =
        [0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
         0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C];

    /// <summary>Ключ из FIPS-197, приложение A.2.</summary>
    private static readonly byte[] Aes192Key =
        [0x8E, 0x73, 0xB0, 0xF7, 0xDA, 0x0E, 0x64, 0x52,
         0xC8, 0x10, 0xF3, 0x2B, 0x80, 0x90, 0x79, 0xE5,
         0x62, 0xF8, 0xEA, 0xD2, 0x52, 0x2C, 0x6B, 0x7B];

    /// <summary>Ключ из FIPS-197, приложение A.3.</summary>
    private static readonly byte[] Aes256Key =
        [0x60, 0x3D, 0xEB, 0x10, 0x15, 0xCA, 0x71, 0xBE,
         0x2B, 0x73, 0xAE, 0xF0, 0x85, 0x7D, 0x77, 0x81,
         0x1F, 0x35, 0x2C, 0x07, 0x3B, 0x61, 0x08, 0xD7,
         0x2D, 0x98, 0x10, 0xA3, 0x09, 0x14, 0xDF, 0xF4];

    private static readonly int[] Sizes = [128, 192, 256];

    // ------------------------------------------------------------------
    // Известные векторы FIPS-197
    // ------------------------------------------------------------------

    [TestMethod]
    public void ExpandKey_Aes128_FirstRoundKeyMatchesFips()
    {
        var expansion = new RijndaelKeyExpansion(128, 128);
        byte[][] roundKeys = expansion.ExpandKey(Aes128Key);

        // w[4..7] из приложения A.1.
        byte[] expected =
            [0xA0, 0xFA, 0xFE, 0x17, 0x88, 0x54, 0x2C, 0xB1,
             0x23, 0xA3, 0x39, 0x39, 0x2A, 0x6C, 0x76, 0x05];

        CollectionAssert.AreEqual(expected, roundKeys[1]);
    }

    [TestMethod]
    public void ExpandKey_Aes128_LastRoundKeyMatchesFips()
    {
        var expansion = new RijndaelKeyExpansion(128, 128);
        byte[][] roundKeys = expansion.ExpandKey(Aes128Key);

        byte[] expected =
            [0xD0, 0x14, 0xF9, 0xA8, 0xC9, 0xEE, 0x25, 0x89,
             0xE1, 0x3F, 0x0C, 0xC8, 0xB6, 0x63, 0x0C, 0xA6];

        CollectionAssert.AreEqual(expected, roundKeys[10]);
    }

    [TestMethod]
    public void ExpandKey_Aes192_LastRoundKeyMatchesFips()
    {
        var expansion = new RijndaelKeyExpansion(128, 192);
        byte[][] roundKeys = expansion.ExpandKey(Aes192Key);

        byte[] expected =
            [0xE9, 0x8B, 0xA0, 0x6F, 0x44, 0x8C, 0x77, 0x3C,
             0x8E, 0xCC, 0x72, 0x04, 0x01, 0x00, 0x22, 0x02];

        CollectionAssert.AreEqual(expected, roundKeys[12]);
    }

    [TestMethod]
    public void ExpandKey_Aes256_LastRoundKeyMatchesFips()
    {
        var expansion = new RijndaelKeyExpansion(128, 256);
        byte[][] roundKeys = expansion.ExpandKey(Aes256Key);

        byte[] expected =
            [0xFE, 0x48, 0x90, 0xD1, 0xE6, 0x18, 0x8D, 0x0B,
             0x04, 0x6D, 0xF3, 0x44, 0x70, 0x6C, 0x63, 0x1E];

        CollectionAssert.AreEqual(expected, roundKeys[14]);
    }

    [TestMethod]
    public void ExpandKey_FirstRoundKey_EqualsKey_WhenBlockNotLargerThanKey()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                if (blockBits > keyBits)
                    continue;

                var expansion = new RijndaelKeyExpansion(blockBits, keyBits);
                byte[] key = CreateKey(keyBits);
                byte[][] roundKeys = expansion.ExpandKey(key);

                CollectionAssert.AreEqual(
                    key.AsSpan(0, blockBits / 8).ToArray(),
                    roundKeys[0],
                    $"block = {blockBits}, key = {keyBits}");
            }
        }
    }

    // ------------------------------------------------------------------
    // Полное покрытие размеров и сверка с эталоном
    // ------------------------------------------------------------------

    [TestMethod]
    public void ExpandKey_MatchesReference_ForAllSizeCombinations()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                int blockBytes = blockBits / 8;
                var expansion = new RijndaelKeyExpansion(blockBits, keyBits);
                byte[] key = CreateKey(keyBits);

                byte[][] actual = expansion.ExpandKey(key);
                byte[][] expected = RijndaelReference.ExpandKey(
                    key, blockBytes, keyBits / 8, AesModulus);

                Assert.HasCount(expected.Length, actual,
                    $"block = {blockBits}, key = {keyBits}");

                for (int round = 0; round < expected.Length; round++)
                {
                    CollectionAssert.AreEqual(
                        expected[round], actual[round],
                        $"block = {blockBits}, key = {keyBits}, round = {round}");
                }
            }
        }
    }

    [TestMethod]
    public void ExpandKey_ReturnsRoundsPlusOneKeysOfBlockSize()
    {
        foreach (int blockBits in Sizes)
        {
            foreach (int keyBits in Sizes)
            {
                var expansion = new RijndaelKeyExpansion(blockBits, keyBits);
                byte[][] roundKeys = expansion.ExpandKey(CreateKey(keyBits));

                Assert.HasCount(expansion.Rounds + 1, roundKeys,
                    $"block = {blockBits}, key = {keyBits}");

                foreach (byte[] roundKey in roundKeys)
                {
                    Assert.HasCount(blockBits / 8, roundKey,
                        $"block = {blockBits}, key = {keyBits}");
                }
            }
        }
    }

    [TestMethod]
    public void ExpandKey_DoesNotMutateKey()
    {
        var expansion = new RijndaelKeyExpansion(128, 256);
        byte[] key = (byte[])Aes256Key.Clone();
        byte[] snapshot = (byte[])key.Clone();

        _ = expansion.ExpandKey(key);

        CollectionAssert.AreEqual(snapshot, key);
    }

    [TestMethod]
    public void ExpandKey_IsDeterministic_AndReturnsFreshArrays()
    {
        var expansion = new RijndaelKeyExpansion(128, 128);

        byte[][] first = expansion.ExpandKey(Aes128Key);
        byte[][] second = expansion.ExpandKey(Aes128Key);

        for (int round = 0; round < first.Length; round++)
        {
            CollectionAssert.AreEqual(first[round], second[round], $"round = {round}");
            Assert.AreNotSame(first[round], second[round],
                $"раундовые ключи не должны разделять память, round = {round}");
        }

        first[0][0] ^= 0xFF;

        Assert.AreEqual(Aes128Key[0], second[0][0],
            "изменение результата не должно влиять на следующий вызов");
    }

    // ------------------------------------------------------------------
    // Свойства размеров
    // ------------------------------------------------------------------

    [TestMethod]
    public void Rounds_FollowMaxOfBlockAndKeyWords()
    {
        int[,] expected = new int[3, 3]
        {
            { 10, 12, 14 },
            { 12, 12, 14 },
            { 14, 14, 14 },
        };

        for (int blockIndex = 0; blockIndex < Sizes.Length; blockIndex++)
        {
            for (int keyIndex = 0; keyIndex < Sizes.Length; keyIndex++)
            {
                var expansion = new RijndaelKeyExpansion(Sizes[blockIndex], Sizes[keyIndex]);

                Assert.AreEqual(
                    expected[blockIndex, keyIndex],
                    expansion.Rounds,
                    $"block = {Sizes[blockIndex]}, key = {Sizes[keyIndex]}");
            }
        }
    }

    [TestMethod]
    public void SizesAndModulus_AreExposed()
    {
        var expansion = new RijndaelKeyExpansion(192, 256, modulus: 0x1D);

        Assert.AreEqual(24, expansion.BlockSizeBytes);
        Assert.AreEqual(32, expansion.KeySizeBytes);
        Assert.AreEqual(24, expansion.RoundKeySizeBytes);
        Assert.AreEqual((byte)0x1D, expansion.Modulus);
        Assert.AreEqual(14, expansion.Rounds);
    }

    // ------------------------------------------------------------------
    // Использование GF-сервиса и S-матриц
    // ------------------------------------------------------------------

    [TestMethod]
    public void ExpandKey_UsesProvidedGfService_AndForwardSBoxOnly()
    {
        var spy = new SpyGf256Service(new Gf256Service());
        var expansion = new RijndaelKeyExpansion(128, 128, spy);

        Assert.AreEqual(10, expansion.Rounds);

        _ = expansion.ExpandKey(Aes128Key);

        Assert.AreEqual(255, spy.InverseCalls,
            "прямая S-матрица строится ровно один раз");
        Assert.IsGreaterThan(0, spy.MultiplyCalls,
            "Rcon должен вычисляться через настроенный GF-сервис");
    }

    [TestMethod]
    public void ExpandKey_InitializesForwardSBoxOnly()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);
        var expansion = new RijndaelKeyExpansion(128, 128, sBoxes: sBoxes);

        Assert.IsFalse(sBoxes.IsForwardInitialized);

        _ = expansion.ExpandKey(Aes128Key);

        Assert.IsTrue(sBoxes.IsForwardInitialized);
        Assert.IsFalse(sBoxes.IsInverseInitialized);
    }

    [TestMethod]
    public void ExpandKey_NonAesModulus_DiffersFromAes()
    {
        var aes = new RijndaelKeyExpansion(128, 128, modulus: 0x1B);
        var other = new RijndaelKeyExpansion(128, 128, modulus: 0x1D);

        byte[][] aesKeys = aes.ExpandKey(Aes128Key);
        byte[][] otherKeys = other.ExpandKey(Aes128Key);

        // Первый раундовый ключ совпадает (это сам ключ), дальше S-матрица влияет.
        CollectionAssert.AreEqual(aesKeys[0], otherKeys[0]);
        CollectionAssert.AreNotEqual(aesKeys[1], otherKeys[1]);
    }

    // ------------------------------------------------------------------
    // Ошибки
    // ------------------------------------------------------------------

    [TestMethod]
    public void Constructor_InvalidBlockSize_Throws()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(64, 128));
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(512, 128));
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(0, 128));
    }

    [TestMethod]
    public void Constructor_InvalidKeySize_Throws()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(128, 64));
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(128, 512));
        Assert.Throws<ArgumentException>(() => new RijndaelKeyExpansion(128, 0));
    }

    [TestMethod]
    public void Constructor_ReducibleModulus_Throws()
    {
        Assert.Throws<ReducibleModulusException>(
            () => new RijndaelKeyExpansion(128, 128, modulus: 0x01));
    }

    [TestMethod]
    public void Constructor_SBoxModulusMismatch_Throws()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), 0x1D);

        Assert.Throws<ArgumentException>(
            () => new RijndaelKeyExpansion(128, 128, modulus: 0x1B, sBoxes: sBoxes));
    }

    [TestMethod]
    public void ExpandKey_NullKey_Throws()
    {
        var expansion = new RijndaelKeyExpansion(128, 128);

        Assert.Throws<ArgumentNullException>(() => expansion.ExpandKey(null!));
    }

    [TestMethod]
    public void ExpandKey_WrongKeyLength_Throws()
    {
        var expansion = new RijndaelKeyExpansion(128, 128);

        Assert.Throws<ArgumentException>(() => expansion.ExpandKey(new byte[15]));
        Assert.Throws<ArgumentException>(() => expansion.ExpandKey(new byte[17]));
        Assert.Throws<ArgumentException>(() => expansion.ExpandKey([]));
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private static byte[] CreateKey(int keyBits)
    {
        var key = new byte[keyBits / 8];

        for (int i = 0; i < key.Length; i++)
            key[i] = (byte)(i * 7 + 3);

        return key;
    }
}
