using Rijndael.Core;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Implementations;
using Rijndael.Gf256.Interfaces;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class Gf256ArithmeticTests
{
    private const byte AesModulus = 0x1B;   // x^8 + x^4 + x^3 + x + 1
    private const byte GcmModulus = 0x1D;   // x^8 + x^4 + x^3 + x^2 + 1

    private static readonly byte[] IrreducibleModuli =
    [
        0x1B, 0x1D, 0x2B, 0x2D, 0x39, 0x3F, 0x4D, 0x5F, 0x63, 0x65,
        0x69, 0x71, 0x77, 0x7B, 0x87, 0x8B, 0x8D, 0x9F, 0xA3, 0xA9,
        0xB1, 0xBD, 0xC3, 0xCF, 0xD7, 0xDD, 0xE7, 0xF3, 0xF5, 0xF9,
    ];

    private IGf256Service _service = null!;

    [TestInitialize]
    public void Setup() => _service = new Gf256Service();

    // ------------------------------------------------------------------
    // Сложение
    // ------------------------------------------------------------------

    [TestMethod]
    public void Add_MatchesBitwiseXor_ForAllBytes()
    {
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                byte expected = (byte)(a ^ b);
                Assert.AreEqual(expected, _service.Add((byte)a, (byte)b), $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    [DataRow(0x57, 0x83, 0xD4)]
    [DataRow(0xFF, 0xFF, 0x00)]
    [DataRow(0x00, 0x00, 0x00)]
    public void Add_KnownValues(int a, int b, int expected)
    {
        Assert.AreEqual((byte)expected, _service.Add((byte)a, (byte)b));
    }

    // ------------------------------------------------------------------
    // Умножение
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0x57, 0x83, 0xC1)]   // пример из FIPS-197
    [DataRow(0x57, 0x13, 0xFE)]   // пример из FIPS-197
    [DataRow(0x00, 0xFF, 0x00)]
    [DataRow(0x01, 0xFF, 0xFF)]
    [DataRow(0xFF, 0xFF, 0x13)]   // проверено независимой эталонной реализацией
    public void Multiply_KnownValues(int a, int b, int expected)
    {
        Assert.AreEqual((byte)expected, _service.Multiply((byte)a, (byte)b, AesModulus));
    }

    [TestMethod]
    public void Multiply_MatchesReference_ForAesModulus()
    {
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                byte expected = Gf256Reference.Multiply((byte)a, (byte)b, AesModulus);
                byte actual = _service.Multiply((byte)a, (byte)b, AesModulus);

                Assert.AreEqual(expected, actual, $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void Multiply_MatchesReference_ForGcmModulus()
    {
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                byte expected = Gf256Reference.Multiply((byte)a, (byte)b, GcmModulus);
                byte actual = _service.Multiply((byte)a, (byte)b, GcmModulus);

                Assert.AreEqual(expected, actual, $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void Multiply_MatchesReference_ForAllIrreducibleModuli()
    {
        foreach (byte modulus in IrreducibleModuli)
        {
            for (int a = 0; a < 256; a++)
            {
                for (int b = 0; b < 256; b++)
                {
                    byte expected = Gf256Reference.Multiply((byte)a, (byte)b, modulus);
                    byte actual = _service.Multiply((byte)a, (byte)b, modulus);

                    Assert.AreEqual(expected, actual,
                        $"modulus = 0x{modulus:X2}, a = 0x{a:X2}, b = 0x{b:X2}");
                }
            }
        }
    }

    [TestMethod]
    public void Multiply_IsCommutative_ForAllBytes()
    {
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                Assert.AreEqual(
                    _service.Multiply((byte)a, (byte)b, AesModulus),
                    _service.Multiply((byte)b, (byte)a, AesModulus),
                    $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void Multiply_IsAssociative_OnSample()
    {
        byte[] sample = [0x00, 0x01, 0x02, 0x53, 0x57, 0x80, 0x83, 0xFF];

        foreach (byte a in sample)
        {
            foreach (byte b in sample)
            {
                foreach (byte c in sample)
                {
                    byte left = _service.Multiply(_service.Multiply(a, b, AesModulus), c, AesModulus);
                    byte right = _service.Multiply(a, _service.Multiply(b, c, AesModulus), AesModulus);

                    Assert.AreEqual(left, right, $"a = 0x{a:X2}, b = 0x{b:X2}, c = 0x{c:X2}");
                }
            }
        }
    }

    [TestMethod]
    public void Multiply_IsDistributive_OnSample()
    {
        byte[] sample = [0x00, 0x01, 0x02, 0x53, 0x57, 0x80, 0x83, 0xFF];

        foreach (byte a in sample)
        {
            foreach (byte b in sample)
            {
                foreach (byte c in sample)
                {
                    byte left = _service.Multiply(_service.Add(a, b), c, AesModulus);
                    byte right = _service.Add(
                        _service.Multiply(a, c, AesModulus),
                        _service.Multiply(b, c, AesModulus));

                    Assert.AreEqual(left, right, $"a = 0x{a:X2}, b = 0x{b:X2}, c = 0x{c:X2}");
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Обратный элемент
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0x01, 0x01)]
    [DataRow(0x02, 0x8D)]
    [DataRow(0x53, 0xCA)]   // пример из FIPS-197
    public void Inverse_KnownValues(int value, int expected)
    {
        Assert.AreEqual((byte)expected, _service.Inverse((byte)value, AesModulus));
    }

    [TestMethod]
    public void Inverse_MatchesReference_ForAllNonZeroElements()
    {
        foreach (byte modulus in new byte[] { AesModulus, GcmModulus })
        {
            for (int value = 1; value < 256; value++)
            {
                byte expected = Gf256Reference.Inverse((byte)value, modulus);
                byte actual = _service.Inverse((byte)value, modulus);

                Assert.AreEqual(expected, actual, $"modulus = 0x{modulus:X2}, a = 0x{value:X2}");
            }
        }
    }

    [TestMethod]
    public void Inverse_ProductWithElementIsOne()
    {
        for (int value = 1; value < 256; value++)
        {
            byte inverse = _service.Inverse((byte)value, AesModulus);

            Assert.AreEqual((byte)1, _service.Multiply((byte)value, inverse, AesModulus),
                $"a = 0x{value:X2}, a^-1 = 0x{inverse:X2}");
        }
    }

    [TestMethod]
    public void Inverse_IsInvolution()
    {
        for (int value = 1; value < 256; value++)
        {
            byte inverse = _service.Inverse((byte)value, AesModulus);

            Assert.AreEqual((byte)value, _service.Inverse(inverse, AesModulus),
                $"a = 0x{value:X2}");
        }
    }

    [TestMethod]
    public void Inverse_Zero_Throws()
    {
        Assert.Throws<ArgumentException>(() => _service.Inverse(0x00, AesModulus));
    }

    // ------------------------------------------------------------------
    // Приводимый модуль
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0x00)]
    [DataRow(0x01)]
    [DataRow(0x02)]
    [DataRow(0x15)]
    [DataRow(0xFF)]
    public void Multiply_ReducibleModulus_Throws(int modulus)
    {
        Assert.Throws<ReducibleModulusException>(
            () => _service.Multiply(0x57, 0x83, (byte)modulus));
    }

    [TestMethod]
    [DataRow(0x00)]
    [DataRow(0x01)]
    [DataRow(0x02)]
    [DataRow(0x15)]
    [DataRow(0xFF)]
    public void Inverse_ReducibleModulus_Throws(int modulus)
    {
        Assert.Throws<ReducibleModulusException>(
            () => _service.Inverse(0x53, (byte)modulus));
    }

    [TestMethod]
    public void Multiply_AllReducibleModuli_Throw()
    {
        for (int modulus = 0; modulus < 256; modulus++)
        {
            if (IrreducibleModuli.Contains((byte)modulus))
                continue;

            Assert.Throws<ReducibleModulusException>(
                () => _service.Multiply(0x57, 0x83, (byte)modulus),
                $"модуль 0x{modulus:X2} должен быть отвергнут");
        }
    }

    [TestMethod]
    public void Inverse_AllReducibleModuli_Throw()
    {
        for (int modulus = 0; modulus < 256; modulus++)
        {
            if (IrreducibleModuli.Contains((byte)modulus))
                continue;

            Assert.Throws<ReducibleModulusException>(
                () => _service.Inverse(0x53, (byte)modulus),
                $"модуль 0x{modulus:X2} должен быть отвергнут");
        }
    }

    [TestMethod]
    public void ReducibleModulusException_ContainsModulusAndParameterName()
    {
        const byte modulus = 0x01;

        ReducibleModulusException exception = Assert.Throws<ReducibleModulusException>(
            () => _service.Multiply(0x57, 0x83, modulus));

        Assert.AreEqual(0x101u, exception.Modulus.Coefficients);
        Assert.AreEqual("modulus", exception.ParamName);
        Assert.AreEqual(new BinaryPolynomial(0x101u), exception.Modulus);
    }

    [TestMethod]
    public void IrreducibleModuli_DoNotThrow()
    {
        foreach (byte modulus in IrreducibleModuli)
        {
            Assert.AreEqual((byte)1, _service.Multiply(0x01, 0x01, modulus));

            byte inverse = _service.Inverse(0x57, modulus);
            Assert.AreEqual((byte)1, _service.Multiply(0x57, inverse, modulus),
                $"modulus = 0x{modulus:X2}");
        }
    }
}
