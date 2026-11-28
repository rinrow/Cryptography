using Rijndael.Core;
using Rijndael.Gf256.Implementations;
using Rijndael.Gf256.Interfaces;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class FactorizationTests
{
    private static readonly BinaryPolynomial XPlusOne = BinaryPolynomial.FromExponents(1, 0);
    private static readonly BinaryPolynomial Quadratic = BinaryPolynomial.FromExponents(2, 1, 0);
    private static readonly BinaryPolynomial Cubic = BinaryPolynomial.FromExponents(3, 1, 0);
    private static readonly BinaryPolynomial Quartic = BinaryPolynomial.FromExponents(4, 1, 0);
    private static readonly BinaryPolynomial AesModulus = new(0x11Bu);

    private IGf256Service _service = null!;

    [TestInitialize]
    public void Setup() => _service = new Gf256Service();

    // ------------------------------------------------------------------
    // Некорректные входные данные
    // ------------------------------------------------------------------

    [TestMethod]
    public void Factorize_Zero_Throws()
    {
        Assert.Throws<ArgumentException>(() => _service.Factorize(BinaryPolynomial.Zero));
    }

    [TestMethod]
    public void Factorize_One_Throws()
    {
        Assert.Throws<ArgumentException>(() => _service.Factorize(BinaryPolynomial.One));
    }

    // ------------------------------------------------------------------
    // Простые случаи
    // ------------------------------------------------------------------

    [TestMethod]
    public void Factorize_LinearPolynomials_ReturnThemselves()
    {
        var x = BinaryPolynomial.FromExponents(1);

        AssertSameFactors([x], _service.Factorize(x));
        AssertSameFactors([XPlusOne], _service.Factorize(XPlusOne));
    }

    [TestMethod]
    public void Factorize_IrreduciblePolynomial_ReturnsItself()
    {
        AssertSameFactors([AesModulus], _service.Factorize(AesModulus));
        AssertSameFactors([Cubic], _service.Factorize(Cubic));
        AssertSameFactors([Quartic], _service.Factorize(Quartic));
    }

    [TestMethod]
    public void Factorize_AllDegreeEightIrreducibles_ReturnThemselves()
    {
        foreach (byte lowByte in _service.GetIrreduciblePolynomials())
        {
            var polynomial = new BinaryPolynomial(0x100u | lowByte);

            IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

            Assert.HasCount(1, factors, $"0x{lowByte:X2}");
            Assert.AreEqual(polynomial, factors[0], $"0x{lowByte:X2}");
        }
    }

    [TestMethod]
    public void Factorize_X8PlusOne_ReturnsEightCopiesOfXPlusOne()
    {
        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(new BinaryPolynomial(0x101u));

        Assert.HasCount(8, factors);
        Assert.IsTrue(factors.All(factor => factor == XPlusOne));
    }

    [TestMethod]
    public void Factorize_PowerOfX_ReturnsRepeatedX()
    {
        var x = BinaryPolynomial.FromExponents(1);
        BinaryPolynomial xToFifth = x * x * x * x * x;

        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(xToFifth);

        Assert.HasCount(5, factors);
        Assert.IsTrue(factors.All(factor => factor == x));
    }

    // ------------------------------------------------------------------
    // Кратности и известные произведения
    // ------------------------------------------------------------------

    [TestMethod]
    public void Factorize_RepeatedFactors_PreservesMultiplicity()
    {
        // (x + 1)^3 * (x^2 + x + 1)^2
        BinaryPolynomial polynomial = XPlusOne * XPlusOne * XPlusOne * Quadratic * Quadratic;

        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

        Assert.HasCount(5, factors);
        Assert.AreEqual(3, factors.Count(factor => factor == XPlusOne));
        Assert.AreEqual(2, factors.Count(factor => factor == Quadratic));
    }

    [TestMethod]
    public void Factorize_KnownProduct_ReturnsExactFactors()
    {
        // (x + 1)^2 * (x^2 + x + 1) * (x^3 + x + 1) * (x^4 + x + 1), степень 11.
        BinaryPolynomial polynomial = XPlusOne * XPlusOne * Quadratic * Cubic * Quartic;

        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

        AssertSameFactors(
            [XPlusOne, XPlusOne, Quadratic, Cubic, Quartic],
            factors);
    }

    [TestMethod]
    public void Factorize_ProductWithLargeIrreducibleFactor_ReturnsIt()
    {
        // x * (x^8 + x^4 + x^3 + x + 1), степень 9.
        var x = BinaryPolynomial.FromExponents(1);
        BinaryPolynomial polynomial = x * AesModulus;

        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

        AssertSameFactors([x, AesModulus], factors);
    }

    [TestMethod]
    public void Factorize_HighDegreePolynomial_RestoresProduct()
    {
        // (x^8 + x^4 + x^3 + x + 1) * (x^2 + x + 1)^3 * (x + 1), степень 15.
        BinaryPolynomial polynomial = AesModulus * Quadratic * Quadratic * Quadratic * XPlusOne;

        IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

        Assert.HasCount(5, factors);
        Assert.AreEqual(1, factors.Count(factor => factor == XPlusOne));
        Assert.AreEqual(3, factors.Count(factor => factor == Quadratic));
        Assert.AreEqual(1, factors.Count(factor => factor == AesModulus));

        BinaryPolynomial product = factors.Aggregate(
            BinaryPolynomial.One, (accumulator, factor) => accumulator * factor);

        Assert.AreEqual(polynomial, product);
    }

    // ------------------------------------------------------------------
    // Полный перебор полиномов степеней 1..10
    // ------------------------------------------------------------------

    [TestMethod]
    public void Factorize_ExhaustiveDegreesOneToTen_IsCorrect()
    {
        for (int degree = 1; degree <= 10; degree++)
        {
            uint leadingTerm = 1u << degree;
            uint tailCount = 1u << degree;

            for (uint tail = 0u; tail < tailCount; tail++)
            {
                var polynomial = new BinaryPolynomial(leadingTerm | tail);

                IReadOnlyList<BinaryPolynomial> factors = _service.Factorize(polynomial);

                Assert.IsNotEmpty(factors, $"Нет множителей у {polynomial}");

                // Произведение множителей совпадает с исходным полиномом.
                BinaryPolynomial product = factors.Aggregate(
                    BinaryPolynomial.One, (accumulator, factor) => accumulator * factor);

                Assert.AreEqual(polynomial.Coefficients, product.Coefficients,
                    $"Разложение {polynomial} не восстанавливает исходный полином");

                // Сумма степеней равна степени исходного полинома.
                Assert.AreEqual(polynomial.Degree, factors.Sum(factor => factor.Degree),
                    $"Неверная сумма степеней для {polynomial}");

                int previousDegree = 0;

                foreach (BinaryPolynomial factor in factors)
                {
                    Assert.IsGreaterThanOrEqualTo(1, factor.Degree,
                        $"Постоянный множитель {factor} в разложении {polynomial}");

                    // Унитарность: старший бит установлен, битов выше степени нет.
                    Assert.AreEqual(1u, factor.Coefficients >> factor.Degree,
                        $"Множитель {factor} не унитарен");

                    Assert.IsTrue(Gf256Reference.IsIrreducible(factor.Coefficients),
                        $"Множитель {factor} полинома {polynomial} приводим");

                    Assert.IsGreaterThanOrEqualTo(previousDegree, factor.Degree,
                        $"Нарушен порядок множителей для {polynomial}");

                    previousDegree = factor.Degree;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Факторизация в самом BinaryPolynomial
    // ------------------------------------------------------------------

    [TestMethod]
    public void BinaryPolynomialFactorize_ZeroAndOne_Throw()
    {
        Assert.Throws<ArgumentException>(() => BinaryPolynomial.Zero.Factorize());
        Assert.Throws<ArgumentException>(() => BinaryPolynomial.One.Factorize());
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_KnownProduct_ReturnsExactFactors()
    {
        // (x + 1)^2 * (x^2 + x + 1) * (x^3 + x + 1) * (x^4 + x + 1)
        BinaryPolynomial polynomial = XPlusOne * XPlusOne * Quadratic * Cubic * Quartic;

        IReadOnlyList<BinaryPolynomial> factors = polynomial.Factorize();

        AssertSameFactors(
            [XPlusOne, XPlusOne, Quadratic, Cubic, Quartic],
            factors);
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_PreservesMultiplicity()
    {
        // (x + 1)^3 * (x^2 + x + 1)^2
        BinaryPolynomial polynomial = XPlusOne * XPlusOne * XPlusOne * Quadratic * Quadratic;

        IReadOnlyList<BinaryPolynomial> factors = polynomial.Factorize();

        Assert.HasCount(5, factors);
        Assert.AreEqual(3, factors.Count(factor => factor == XPlusOne));
        Assert.AreEqual(2, factors.Count(factor => factor == Quadratic));
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_Irreducible_ReturnsItself()
    {
        AssertSameFactors([AesModulus], AesModulus.Factorize());
        AssertSameFactors([Cubic], Cubic.Factorize());
        AssertSameFactors([Quartic], Quartic.Factorize());
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_AllDegreeEightIrreducibles_ReturnThemselves()
    {
        foreach (byte lowByte in _service.GetIrreduciblePolynomials())
        {
            var polynomial = new BinaryPolynomial(0x100u | lowByte);
            IReadOnlyList<BinaryPolynomial> factors = polynomial.Factorize();

            Assert.HasCount(1, factors, $"0x{lowByte:X2}");
            Assert.AreEqual(polynomial, factors[0], $"0x{lowByte:X2}");
        }
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_X8PlusOne_ReturnsEightCopiesOfXPlusOne()
    {
        IReadOnlyList<BinaryPolynomial> factors = new BinaryPolynomial(0x101u).Factorize();

        Assert.HasCount(8, factors);
        Assert.IsTrue(factors.All(factor => factor == XPlusOne));
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_MatchesService_ForAllDegreesOneToTen()
    {
        for (int degree = 1; degree <= 10; degree++)
        {
            uint leadingTerm = 1u << degree;
            uint tailCount = 1u << degree;

            for (uint tail = 0u; tail < tailCount; tail++)
            {
                var polynomial = new BinaryPolynomial(leadingTerm | tail);

                IReadOnlyList<BinaryPolynomial> fromStruct = polynomial.Factorize();
                IReadOnlyList<BinaryPolynomial> fromService = _service.Factorize(polynomial);

                CollectionAssert.AreEqual(
                    fromService.ToArray(),
                    fromStruct.ToArray(),
                    $"разные разложения для {polynomial}");
            }
        }
    }

    [TestMethod]
    public void BinaryPolynomialFactorize_HighDegree_RestoresProduct()
    {
        // (x^8 + x^4 + x^3 + x + 1) * (x^2 + x + 1)^3 * (x + 1)
        BinaryPolynomial polynomial = AesModulus * Quadratic * Quadratic * Quadratic * XPlusOne;

        IReadOnlyList<BinaryPolynomial> factors = polynomial.Factorize();

        Assert.HasCount(5, factors);

        BinaryPolynomial product = factors.Aggregate(
            BinaryPolynomial.One, (accumulator, factor) => accumulator * factor);

        Assert.AreEqual(polynomial, product);
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private static void AssertSameFactors(
        IEnumerable<BinaryPolynomial> expected,
        IReadOnlyList<BinaryPolynomial> actual)
    {
        CollectionAssert.AreEqual(
            expected.OrderBy(factor => factor.Coefficients).ToArray(),
            actual.OrderBy(factor => factor.Coefficients).ToArray());
    }
}
