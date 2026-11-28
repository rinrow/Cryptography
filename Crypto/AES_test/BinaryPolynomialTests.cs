using Rijndael.Core;

namespace AES_test;

[TestClass]
public sealed class BinaryPolynomialTests
{
    // ------------------------------------------------------------------
    // Представление и степень
    // ------------------------------------------------------------------

    [TestMethod]
    public void Zero_HasDegreeMinusOne()
    {
        Assert.AreEqual(-1, BinaryPolynomial.Zero.Degree);
        Assert.IsTrue(BinaryPolynomial.Zero.IsZero);
        Assert.IsFalse(BinaryPolynomial.Zero.IsOne);
    }

    [TestMethod]
    public void One_HasDegreeZero()
    {
        Assert.AreEqual(0, BinaryPolynomial.One.Degree);
        Assert.IsTrue(BinaryPolynomial.One.IsOne);
        Assert.IsFalse(BinaryPolynomial.One.IsZero);
    }

    [TestMethod]
    [DataRow(0x01u, 0)]
    [DataRow(0x02u, 1)]
    [DataRow(0x03u, 1)]
    [DataRow(0x80u, 7)]
    [DataRow(0x100u, 8)]
    [DataRow(0x11Bu, 8)]
    [DataRow(0x80000000u, 31)]
    public void Degree_MatchesHighestSetBit(uint coefficients, int expectedDegree)
    {
        Assert.AreEqual(expectedDegree, new BinaryPolynomial(coefficients).Degree);
    }

    [TestMethod]
    [DataRow(0b1011u, 0, true)]
    [DataRow(0b1011u, 1, true)]
    [DataRow(0b1011u, 2, false)]
    [DataRow(0b1011u, 3, true)]
    public void HasCoefficient_ReturnsBit(uint coefficients, int exponent, bool expected)
    {
        Assert.AreEqual(expected, new BinaryPolynomial(coefficients).HasCoefficient(exponent));
    }

    [TestMethod]
    [DataRow(-1)]
    [DataRow(32)]
    public void HasCoefficient_OutOfRange_Throws(int exponent)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new BinaryPolynomial(0xFFu).HasCoefficient(exponent));
    }

    [TestMethod]
    public void FromExponents_BuildsPolynomial()
    {
        BinaryPolynomial polynomial = BinaryPolynomial.FromExponents(0, 1, 3);

        Assert.AreEqual(0b1011u, polynomial.Coefficients);
        Assert.AreEqual(3, polynomial.Degree);
    }

    [TestMethod]
    public void FromExponents_Empty_ReturnsZero()
    {
        Assert.IsTrue(BinaryPolynomial.FromExponents().IsZero);
    }

    [TestMethod]
    [DataRow(-1)]
    [DataRow(32)]
    public void FromExponents_OutOfRange_Throws(int exponent)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => BinaryPolynomial.FromExponents(exponent));
    }

    [TestMethod]
    public void ToByte_ReturnsLowByte()
    {
        Assert.AreEqual((byte)0x00, BinaryPolynomial.Zero.ToByte());
        Assert.AreEqual((byte)0xFF, new BinaryPolynomial(0xFFu).ToByte());
    }

    [TestMethod]
    public void ToByte_DegreeAboveSeven_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => new BinaryPolynomial(0x100u).ToByte());
    }

    [TestMethod]
    [DataRow(0u, "0")]
    [DataRow(1u, "1")]
    [DataRow(2u, "x")]
    [DataRow(3u, "x + 1")]
    [DataRow(0b111u, "x^2 + x + 1")]
    [DataRow(0x11Bu, "x^8 + x^4 + x^3 + x + 1")]
    public void ToString_FormatsPolynomial(uint coefficients, string expected)
    {
        Assert.AreEqual(expected, new BinaryPolynomial(coefficients).ToString());
    }

    [TestMethod]
    public void Equality_ComparesCoefficients()
    {
        Assert.AreEqual(new BinaryPolynomial(0x57u), new BinaryPolynomial(0x57u));
        Assert.IsTrue(new BinaryPolynomial(0x57u) == new BinaryPolynomial(0x57u));
        Assert.IsTrue(new BinaryPolynomial(0x57u) != new BinaryPolynomial(0x58u));
        Assert.AreEqual(new BinaryPolynomial(0x57u).GetHashCode(), new BinaryPolynomial(0x57u).GetHashCode());
    }

    // ------------------------------------------------------------------
    // Сложение и вычитание
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0x57u, 0x83u, 0xD4u)]
    [DataRow(0x00u, 0x00u, 0x00u)]
    [DataRow(0xFFu, 0xFFu, 0x00u)]
    [DataRow(0x01u, 0x80u, 0x81u)]
    public void Addition_IsBitwiseXor(uint a, uint b, uint expected)
    {
        Assert.AreEqual(expected, (new BinaryPolynomial(a) + new BinaryPolynomial(b)).Coefficients);
    }

    [TestMethod]
    public void Subtraction_EqualsAddition_ForAllBytes()
    {
        for (uint a = 0; a < 256; a++)
        {
            for (uint b = 0; b < 256; b++)
            {
                var left = new BinaryPolynomial(a);
                var right = new BinaryPolynomial(b);

                Assert.AreEqual((left + right).Coefficients, (left - right).Coefficients,
                    $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    // ------------------------------------------------------------------
    // Умножение без приведения
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0b11u, 0b11u, 0b101u)]      // (x + 1)^2 = x^2 + 1
    [DataRow(0b10u, 0b10u, 0b100u)]      // x * x = x^2
    [DataRow(0b11u, 0b111u, 0b1001u)]    // (x + 1)(x^2 + x + 1) = x^3 + 1
    [DataRow(0x00u, 0xFFu, 0x00u)]
    [DataRow(0x01u, 0xFFu, 0xFFu)]
    public void Multiplication_IsCarryless(uint a, uint b, uint expected)
    {
        Assert.AreEqual(expected, (new BinaryPolynomial(a) * new BinaryPolynomial(b)).Coefficients);
    }

    [TestMethod]
    public void Multiplication_IsCommutative_ForAllBytes()
    {
        for (uint a = 0; a < 256; a++)
        {
            for (uint b = 0; b < 256; b++)
            {
                var left = new BinaryPolynomial(a);
                var right = new BinaryPolynomial(b);

                Assert.AreEqual((left * right).Coefficients, (right * left).Coefficients,
                    $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void Multiplication_DegreeOverflow_Throws()
    {
        var high = new BinaryPolynomial(1u << 16);

        Assert.Throws<OverflowException>(() => _ = high * high);
    }

    [TestMethod]
    public void Multiplication_MaxAllowedDegree_DoesNotThrow()
    {
        var a = new BinaryPolynomial(1u << 15);
        var b = new BinaryPolynomial(1u << 16);

        Assert.AreEqual(31, (a * b).Degree);
    }

    // ------------------------------------------------------------------
    // Деление с остатком
    // ------------------------------------------------------------------

    [TestMethod]
    public void DivRem_ReturnsQuotientAndRemainder()
    {
        // x^3 + x + 1 = (x + 1)(x^2 + x) + 1
        BinaryPolynomial quotient = BinaryPolynomial.DivRem(
            new BinaryPolynomial(0b1011u),
            new BinaryPolynomial(0b11u),
            out BinaryPolynomial remainder);

        Assert.AreEqual(0b110u, quotient.Coefficients);
        Assert.AreEqual(0b1u, remainder.Coefficients);
    }

    [TestMethod]
    public void DivRem_SatisfiesDivisionIdentity_ForAllPairs()
    {
        for (uint a = 0; a < 256; a++)
        {
            for (uint b = 1; b < 256; b++)
            {
                var dividend = new BinaryPolynomial(a);
                var divisor = new BinaryPolynomial(b);

                BinaryPolynomial quotient = BinaryPolynomial.DivRem(dividend, divisor, out BinaryPolynomial remainder);

                Assert.AreEqual(a, (quotient * divisor + remainder).Coefficients,
                    $"a = 0x{a:X2}, b = 0x{b:X2}");
                Assert.IsTrue(remainder.IsZero || remainder.Degree < divisor.Degree,
                    $"Остаток не меньше делителя: a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void DivRem_ByZero_Throws()
    {
        Assert.Throws<DivideByZeroException>(
            () => BinaryPolynomial.DivRem(new BinaryPolynomial(0xFFu), BinaryPolynomial.Zero, out _));
    }

    [TestMethod]
    public void Modulo_ReturnsRemainder()
    {
        Assert.AreEqual(0b1u, (new BinaryPolynomial(0b1011u) % new BinaryPolynomial(0b11u)).Coefficients);
    }

    [TestMethod]
    public void Division_ReturnsQuotient()
    {
        Assert.AreEqual(0b110u, (new BinaryPolynomial(0b1011u) / new BinaryPolynomial(0b11u)).Coefficients);
    }

    // ------------------------------------------------------------------
    // НОД и расширенный Евклид
    // ------------------------------------------------------------------

    [TestMethod]
    [DataRow(0b101u, 0b11u, 0b11u)]      // gcd(x^2 + 1, x + 1) = x + 1
    [DataRow(0b1001u, 0b101u, 0b11u)]    // gcd(x^3 + 1, x^2 + 1) = x + 1
    [DataRow(0b1011u, 0b0u, 0b1011u)]    // gcd(a, 0) = a
    [DataRow(0b0u, 0b1011u, 0b1011u)]    // gcd(0, b) = b
    [DataRow(0b0u, 0b0u, 0b0u)]
    public void Gcd_KnownValues(uint a, uint b, uint expected)
    {
        Assert.AreEqual(expected, BinaryPolynomial.Gcd(new BinaryPolynomial(a), new BinaryPolynomial(b)).Coefficients);
    }

    [TestMethod]
    public void Gcd_DividesBothOperands_ForAllBytes()
    {
        for (uint a = 0; a < 256; a++)
        {
            for (uint b = 0; b < 256; b++)
            {
                var left = new BinaryPolynomial(a);
                var right = new BinaryPolynomial(b);
                BinaryPolynomial gcd = BinaryPolynomial.Gcd(left, right);

                Assert.IsTrue(gcd.IsZero || (left % gcd).IsZero,
                    $"НОД не делит a: a = 0x{a:X2}, b = 0x{b:X2}");
                Assert.IsTrue(gcd.IsZero || (right % gcd).IsZero,
                    $"НОД не делит b: a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void ExtendedGcd_SatisfiesBezout_ForAllSmallPairs()
    {
        for (uint a = 0; a < 64; a++)
        {
            for (uint b = 0; b < 64; b++)
            {
                var left = new BinaryPolynomial(a);
                var right = new BinaryPolynomial(b);

                (BinaryPolynomial gcd, BinaryPolynomial s, BinaryPolynomial t) =
                    BinaryPolynomial.ExtendedGcd(left, right);

                Assert.AreEqual(
                    gcd.Coefficients,
                    (left * s + right * t).Coefficients,
                    $"Безу не выполнен: a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }

    [TestMethod]
    public void ExtendedGcd_ReturnsSameGcd_ForAllSmallPairs()
    {
        for (uint a = 0; a < 64; a++)
        {
            for (uint b = 0; b < 64; b++)
            {
                var left = new BinaryPolynomial(a);
                var right = new BinaryPolynomial(b);

                Assert.AreEqual(
                    BinaryPolynomial.Gcd(left, right).Coefficients,
                    BinaryPolynomial.ExtendedGcd(left, right).Gcd.Coefficients,
                    $"a = 0x{a:X2}, b = 0x{b:X2}");
            }
        }
    }
}
