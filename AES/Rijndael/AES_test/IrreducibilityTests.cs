using Rijndael.Core;
using Rijndael.Gf256.Implementations;
using Rijndael.Gf256.Interfaces;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class IrreducibilityTests
{
    /// <summary>
    /// Эталонный список всех 30 неприводимых полиномов степени 8 над GF(2).
    /// Хранятся младшие байты: полный полином — x^8 + байт.
    /// </summary>
    private static readonly byte[] ExpectedIrreducibleLowBytes =
    [
        0x1B, 0x1D, 0x2B, 0x2D, 0x39, 0x3F, 0x4D, 0x5F, 0x63, 0x65,
        0x69, 0x71, 0x77, 0x7B, 0x87, 0x8B, 0x8D, 0x9F, 0xA3, 0xA9,
        0xB1, 0xBD, 0xC3, 0xCF, 0xD7, 0xDD, 0xE7, 0xF3, 0xF5, 0xF9,
    ];

    private IGf256Service _service = null!;

    [TestInitialize]
    public void Setup() => _service = new Gf256Service();

    // ------------------------------------------------------------------
    // Коллекция неприводимых полиномов степени 8
    // ------------------------------------------------------------------

    [TestMethod]
    public void GetIrreduciblePolynomials_ReturnsExactlyThirty()
    {
        Assert.HasCount(30, _service.GetIrreduciblePolynomials());
    }

    [TestMethod]
    public void GetIrreduciblePolynomials_MatchesKnownList()
    {
        CollectionAssert.AreEqual(
            ExpectedIrreducibleLowBytes,
            _service.GetIrreduciblePolynomials().ToArray());
    }

    [TestMethod]
    public void GetIrreduciblePolynomials_HasNoDuplicates()
    {
        IReadOnlyList<byte> polynomials = _service.GetIrreduciblePolynomials();

        CollectionAssert.AllItemsAreUnique(polynomials.ToArray());
    }

    [TestMethod]
    public void GetIrreduciblePolynomials_AllHaveDegreeEight()
    {
        foreach (byte lowByte in _service.GetIrreduciblePolynomials())
        {
            var polynomial = new BinaryPolynomial(0x100u | lowByte);

            Assert.AreEqual(8, polynomial.Degree, $"0x{lowByte:X2}");
            Assert.IsTrue(_service.IsIrreducible(lowByte), $"0x{lowByte:X2}");
            Assert.IsTrue(Gf256Reference.IsIrreducible(polynomial.Coefficients), $"0x{lowByte:X2}");
        }
    }

    // ------------------------------------------------------------------
    // Проверка отдельных полиномов
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0x1B, true)]    // модуль AES
    [DataRow(0x1D, true)]    // модуль AES-GCM
    [DataRow(0x2B, true)]
    [DataRow(0xF9, true)]
    [DataRow(0x00, false)]   // x^8
    [DataRow(0x01, false)]   // x^8 + 1 = (x + 1)^8
    [DataRow(0x02, false)]   // x^8 + x
    [DataRow(0x15, false)]   // x^8 + x^4 + x^2 + 1 делится на x + 1
    [DataRow(0xFF, false)]
    public void IsIrreducible_KnownModuli(int modulus, bool expected)
    {
        Assert.AreEqual(expected, _service.IsIrreducible((byte)modulus), $"модуль 0x{modulus:X2}");
    }

    [TestMethod]
    public void IsIrreducible_MatchesReference_ForAllModuli()
    {
        for (int modulus = 0; modulus < 256; modulus++)
        {
            bool expected = Gf256Reference.IsIrreducible(0x100u | (uint)modulus);
            bool actual = _service.IsIrreducible((byte)modulus);

            Assert.AreEqual(expected, actual, $"модуль 0x{modulus:X2}");
        }
    }

    [TestMethod]
    public void IsIrreducible_ByteAndPolynomialOverloads_Agree()
    {
        for (int modulus = 0; modulus < 256; modulus++)
        {
            var polynomial = new BinaryPolynomial(0x100u | (uint)modulus);

            Assert.AreEqual(
                _service.IsIrreducible((byte)modulus),
                _service.IsIrreducible(polynomial),
                $"модуль 0x{modulus:X2}");
        }
    }

    [TestMethod]
    [DataRow(0b111u, true)]      // x^2 + x + 1
    [DataRow(0b1011u, true)]     // x^3 + x + 1
    [DataRow(0b1101u, true)]     // x^3 + x^2 + 1
    [DataRow(0b10011u, true)]    // x^4 + x + 1
    [DataRow(0b11111u, true)]    // x^4 + x^3 + x^2 + x + 1
    [DataRow(0b101u, false)]     // x^2 + 1 = (x + 1)^2
    [DataRow(0b1111u, false)]    // x^3 + x^2 + x + 1 = (x + 1)(x^2 + 1)
    [DataRow(0b10101u, false)]   // x^4 + x^2 + 1 = (x^2 + x + 1)^2
    public void IsIrreducible_LowDegreePolynomials(uint polynomial, bool expected)
    {
        Assert.AreEqual(expected, _service.IsIrreducible(new BinaryPolynomial(polynomial)));
    }

    [TestMethod]
    public void IsIrreducible_DegreeBelowTwo_Throws()
    {
        Assert.Throws<ArgumentException>(() => _service.IsIrreducible(BinaryPolynomial.Zero));
        Assert.Throws<ArgumentException>(() => _service.IsIrreducible(BinaryPolynomial.One));
        Assert.Throws<ArgumentException>(() => _service.IsIrreducible(BinaryPolynomial.FromExponents(1)));
    }

    [TestMethod]
    public void IsIrreducible_AesModulusPolynomial_ReturnsTrue()
    {
        Assert.IsTrue(_service.IsIrreducible(new BinaryPolynomial(0x11Bu)));
    }

    [TestMethod]
    public void IsIrreducible_ReducibleDegreeEight_ReturnsFalse()
    {
        // x^8 + 1 = (x + 1)^8
        Assert.IsFalse(_service.IsIrreducible(new BinaryPolynomial(0x101u)));
    }
}
