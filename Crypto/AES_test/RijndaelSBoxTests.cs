using Crypto.Rijndael;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Implementations;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class RijndaelSBoxTests
{
    private const byte AesModulus = 0x1B;

    /// <summary>
    /// Опубликованная таблица S-матрицы AES (FIPS-197, рис. 7).
    /// Взята как внешние данные, а не вычислена кодом проекта.
    /// </summary>
    private static readonly byte[] PublishedAesSBox =
    [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ];

    private static readonly byte[] SampleModuli = [0x1B, 0x1D, 0x2B, 0x8D, 0xF9];

    // ------------------------------------------------------------------
    // Соответствие опубликованной таблице AES
    // ------------------------------------------------------------------

    [TestMethod]
    public void Forward_AesModulus_MatchesPublishedTable()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        CollectionAssert.AreEqual(PublishedAesSBox, sBoxes.Forward);
    }

    [TestMethod]
    public void Inverse_AesModulus_IsInverseOfPublishedTable()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        CollectionAssert.AreEqual(InvertTable(PublishedAesSBox), sBoxes.Inverse);
    }

    [TestMethod]
    public void Forward_KnownValues()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        Assert.AreEqual((byte)0x63, sBoxes.Forward[0x00]);
        Assert.AreEqual((byte)0x7C, sBoxes.Forward[0x01]);
        Assert.AreEqual((byte)0xED, sBoxes.Forward[0x53]);
        Assert.AreEqual((byte)0x16, sBoxes.Forward[0xFF]);
    }

    [TestMethod]
    public void Inverse_KnownValues()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        Assert.AreEqual((byte)0x00, sBoxes.Inverse[0x63]);
        Assert.AreEqual((byte)0x53, sBoxes.Inverse[0xED]);
        Assert.AreEqual((byte)0x7C, sBoxes.Inverse[0x10]);
    }

    // ------------------------------------------------------------------
    // Взаимная обратность и перестановочность
    // ------------------------------------------------------------------

    [TestMethod]
    public void ForwardAndInverse_AreMutuallyInverse_ForAllBytes()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        for (int value = 0; value < 256; value++)
        {
            Assert.AreEqual((byte)value, sBoxes.Inverse[sBoxes.Forward[value]],
                $"Inverse[Forward[0x{value:X2}]]");
            Assert.AreEqual((byte)value, sBoxes.Forward[sBoxes.Inverse[value]],
                $"Forward[Inverse[0x{value:X2}]]");
        }
    }

    [TestMethod]
    public void Tables_ArePermutations_ForSampleModuli()
    {
        foreach (byte modulus in SampleModuli)
        {
            var sBoxes = new RijndaelSBoxes(new Gf256Service(), modulus);

            CollectionAssert.AllItemsAreUnique(sBoxes.Forward, $"прямая матрица, модуль 0x{modulus:X2}");
            CollectionAssert.AllItemsAreUnique(sBoxes.Inverse, $"обратная матрица, модуль 0x{modulus:X2}");
            CollectionAssert.AreEquivalent(sBoxes.Forward, sBoxes.Inverse,
                $"матрицы должны содержать одни и те же элементы, модуль 0x{modulus:X2}");
        }
    }

    [TestMethod]
    public void Tables_MatchReference_ForSampleModuli()
    {
        foreach (byte modulus in SampleModuli)
        {
            var sBoxes = new RijndaelSBoxes(new Gf256Service(), modulus);
            (byte[] expectedForward, byte[] expectedInverse) = RijndaelReference.GetSBoxes(modulus);

            CollectionAssert.AreEqual(expectedForward, sBoxes.Forward, $"прямая, модуль 0x{modulus:X2}");
            CollectionAssert.AreEqual(expectedInverse, sBoxes.Inverse, $"обратная, модуль 0x{modulus:X2}");
        }
    }

    [TestMethod]
    public void DifferentModuli_ProduceDifferentTables()
    {
        var aes = new RijndaelSBoxes(new Gf256Service(), 0x1B);
        var gcm = new RijndaelSBoxes(new Gf256Service(), 0x1D);

        CollectionAssert.AreNotEqual(aes.Forward, gcm.Forward);
        CollectionAssert.AreNotEqual(aes.Inverse, gcm.Inverse);
    }

    // ------------------------------------------------------------------
    // Отложенная инициализация
    // ------------------------------------------------------------------

    [TestMethod]
    public void Construction_DoesNotBuildTables()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        Assert.IsFalse(sBoxes.IsForwardInitialized, "прямая матрица не должна строиться в конструкторе");
        Assert.IsFalse(sBoxes.IsInverseInitialized, "обратная матрица не должна строиться в конструкторе");
    }

    [TestMethod]
    public void Forward_InitializesOnlyForwardTable()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        _ = sBoxes.Forward;

        Assert.IsTrue(sBoxes.IsForwardInitialized);
        Assert.IsFalse(sBoxes.IsInverseInitialized);
    }

    [TestMethod]
    public void Inverse_InitializesOnlyInverseTable()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        _ = sBoxes.Inverse;

        Assert.IsTrue(sBoxes.IsInverseInitialized);
        Assert.IsFalse(sBoxes.IsForwardInitialized);
    }

    [TestMethod]
    public void Forward_IsCached_BetweenAccesses()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), AesModulus);

        Assert.AreSame(sBoxes.Forward, sBoxes.Forward);
        Assert.AreSame(sBoxes.Inverse, sBoxes.Inverse);
    }

    // ------------------------------------------------------------------
    // Независимость построения прямой и обратной матриц
    // ------------------------------------------------------------------

    [TestMethod]
    public void Inverse_IsBuiltIndependently_OfForwardTable()
    {
        var spy = new SpyGf256Service(new Gf256Service());
        var sBoxes = new RijndaelSBoxes(spy, AesModulus);

        _ = sBoxes.Forward;
        int afterForward = spy.InverseCalls;

        Assert.AreEqual(255, afterForward,
            "прямая матрица должна обращать все 255 ненулевых элементов");
        Assert.IsFalse(sBoxes.IsInverseInitialized);

        _ = sBoxes.Inverse;

        Assert.AreEqual(255, spy.InverseCalls - afterForward,
            "обратная матрица должна строиться с нуля, а не из прямой");
    }

    [TestMethod]
    public void Forward_IsBuiltIndependently_OfInverseTable()
    {
        var spy = new SpyGf256Service(new Gf256Service());
        var sBoxes = new RijndaelSBoxes(spy, AesModulus);

        _ = sBoxes.Inverse;
        int afterInverse = spy.InverseCalls;

        Assert.AreEqual(255, afterInverse,
            "обратная матрица должна обращать все 255 ненулевых прообразов");
        Assert.IsFalse(sBoxes.IsForwardInitialized);

        _ = sBoxes.Forward;

        Assert.AreEqual(255, spy.InverseCalls - afterInverse,
            "прямая матрица должна строиться с нуля, а не из обратной");
    }

    // ------------------------------------------------------------------
    // Свойства и ошибки конструктора
    // ------------------------------------------------------------------

    [TestMethod]
    public void Modulus_IsExposed()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), 0x1D);

        Assert.AreEqual((byte)0x1D, sBoxes.Modulus);
    }

    [TestMethod]
    public void Constructor_NullService_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new RijndaelSBoxes(null!, AesModulus));
    }

    [TestMethod]
    public void Constructor_ReducibleModulus_Throws()
    {
        Assert.Throws<ReducibleModulusException>(
            () => new RijndaelSBoxes(new Gf256Service(), 0x01));
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private static byte[] InvertTable(byte[] table)
    {
        var inverse = new byte[256];

        for (int value = 0; value < 256; value++)
            inverse[table[value]] = (byte)value;

        return inverse;
    }
}
