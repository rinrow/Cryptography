using Rijndael.Core;
using Rijndael.Gf256.Exceptions;
using Rijndael.Gf256.Implementations;
using Rijndael.Gf256.Interfaces;

// Модуль AES: m(x) = x^8 + x^4 + x^3 + x + 1. В байте хранятся младшие 8 коэффициентов.
const byte aesModulus = 0x1B;

IGf256Service gf = new Gf256Service();

DemoIrreduciblePolynomials(gf);
DemoArithmetic(gf, aesModulus);
DemoReducibleModulus(gf);
DemoFactorization(gf, aesModulus);
SelfCheck(gf, aesModulus);

// ----------------------------------------------------------------------
// 1. Коллекция всех неприводимых полиномов степени 8
// ----------------------------------------------------------------------
static void DemoIrreduciblePolynomials(IGf256Service gf)
{
    Console.WriteLine("=== 1. Все неприводимые над GF(2) полиномы степени 8 ===");

    IReadOnlyList<byte> polynomials = gf.GetIrreduciblePolynomials();
    Console.WriteLine($"Найдено: {polynomials.Count} (ожидается 30)");
    Console.WriteLine();

    for (int index = 0; index < polynomials.Count; index++)
    {
        byte lowByte = polynomials[index];
        Console.WriteLine($"  {index + 1,2}. 0x{0x100 | lowByte:X3}  {ModulusPolynomial(lowByte)}");
    }

    Console.WriteLine();
}

// ----------------------------------------------------------------------
// 2. Арифметика GF(256) по модулю AES
// ----------------------------------------------------------------------
static void DemoArithmetic(IGf256Service gf, byte modulus)
{
    Console.WriteLine("=== 2. Арифметика GF(256), модуль AES ===");
    Console.WriteLine($"m(x) = {ModulusPolynomial(modulus)} (0x11B, байт модуля 0x{modulus:X2})");
    Console.WriteLine();

    byte a = 0x57;
    byte b = 0x83;

    Console.WriteLine($"a = 0x{a:X2} = {new BinaryPolynomial(a)}");
    Console.WriteLine($"b = 0x{b:X2} = {new BinaryPolynomial(b)}");
    Console.WriteLine();

    byte sum = gf.Add(a, b);
    Console.WriteLine($"Сложение:         a + b  = 0x{sum:X2} ({new BinaryPolynomial(sum)})");

    byte product = gf.Multiply(a, b, modulus);
    Console.WriteLine($"Умножение:        a * b  = 0x{product:X2} ({new BinaryPolynomial(product)})");

    byte value = 0x53;
    byte inverse = gf.Inverse(value, modulus);
    Console.WriteLine($"Обратный элемент: a^-1   = 0x{inverse:X2} ({new BinaryPolynomial(inverse)})");
    Console.WriteLine($"Проверка:         0x{value:X2} * 0x{inverse:X2} = 0x{gf.Multiply(value, inverse, modulus):X2}");
    Console.WriteLine();
}

// ----------------------------------------------------------------------
// 3. Исключение при приводимом модуле и его перехват
// ----------------------------------------------------------------------
static void DemoReducibleModulus(IGf256Service gf)
{
    Console.WriteLine("=== 3. Операции по приводимому модулю ===");
    Console.WriteLine();

    byte[] reducibleModuli = [0x00, 0x01, 0x02];

    foreach (byte modulus in reducibleModuli)
    {
        Console.WriteLine($"Модуль 0x{modulus:X2}: {ModulusPolynomial(modulus)} — "
            + $"{(gf.IsIrreducible(modulus) ? "неприводим" : "приводим")}");
    }

    Console.WriteLine();

    try
    {
        byte product = gf.Multiply(0x57, 0x83, 0x01);
        Console.WriteLine($"Multiply неожиданно вернул 0x{product:X2}.");
    }
    catch (ReducibleModulusException exception)
    {
        Console.WriteLine($"Перехвачено {nameof(ReducibleModulusException)} в Multiply(0x57, 0x83, 0x01):");
        Console.WriteLine($"  {exception.Message}");
        Console.WriteLine($"  ParamName = {exception.ParamName}");
    }

    try
    {
        byte inverse = gf.Inverse(0x53, 0x00);
        Console.WriteLine($"Inverse неожиданно вернул 0x{inverse:X2}.");
    }
    catch (ReducibleModulusException exception)
    {
        Console.WriteLine($"Перехвачено {nameof(ReducibleModulusException)} в Inverse(0x53, 0x00):");
        Console.WriteLine($"  {exception.Message}");
    }

    Console.WriteLine();
}

// ----------------------------------------------------------------------
// 4. Разложение полиномов на неприводимые множители
// ----------------------------------------------------------------------
static void DemoFactorization(IGf256Service gf, byte modulus)
{
    Console.WriteLine("=== 4. Разложение двоичных полиномов на неприводимые множители ===");
    Console.WriteLine();

    BinaryPolynomial xPlusOne = BinaryPolynomial.FromExponents(1, 0);
    BinaryPolynomial quadratic = BinaryPolynomial.FromExponents(2, 1, 0);   // x^2 + x + 1
    BinaryPolynomial cubic = BinaryPolynomial.FromExponents(3, 1, 0);       // x^3 + x + 1
    BinaryPolynomial quartic = BinaryPolynomial.FromExponents(4, 1, 0);     // x^4 + x + 1

    // x^8 + 1 = (x + 1)^8 над GF(2).
    PrintFactorization(gf, BinaryPolynomial.FromExponents(8, 0));

    // Модуль AES неприводим — раскладывается сам в себя.
    PrintFactorization(gf, ModulusPolynomial(modulus));

    // (x + 1)^2 * (x^2 + x + 1) * (x^3 + x + 1) * (x^4 + x + 1), степень 11.
    PrintFactorization(gf, xPlusOne * xPlusOne * quadratic * cubic * quartic);

    // (x^8 + x^4 + x^3 + x + 1) * (x^2 + x + 1)^3 * (x + 1), степень 15.
    PrintFactorization(gf, ModulusPolynomial(modulus) * quadratic * quadratic * quadratic * xPlusOne);
}

static void PrintFactorization(IGf256Service gf, BinaryPolynomial polynomial)
{
    IReadOnlyList<BinaryPolynomial> factors = gf.Factorize(polynomial);

    string grouped = factors.Count == 1
        ? factors[0].ToString()
        : string.Join(" * ", factors
            .GroupBy(factor => factor)
            .Select(FormatFactorGroup));

    Console.WriteLine($"  {polynomial}");
    Console.WriteLine($"    = {grouped}");
    Console.WriteLine($"    множителей: {factors.Count}, различных: {factors.Distinct().Count()}");
    Console.WriteLine();
}

static string FormatFactorGroup(IGrouping<BinaryPolynomial, BinaryPolynomial> group)
{
    BinaryPolynomial factor = group.Key;
    string text = CountTerms(factor) > 1 ? $"({factor})" : factor.ToString();

    return group.Count() == 1 ? text : $"{text}^{group.Count()}";
}

static int CountTerms(BinaryPolynomial polynomial)
{
    int count = 0;

    for (int exponent = 0; exponent <= polynomial.Degree; exponent++)
    {
        if (polynomial.HasCoefficient(exponent))
            count++;
    }

    return count;
}

// ----------------------------------------------------------------------
// 5. Самопроверка
// ----------------------------------------------------------------------
static void SelfCheck(IGf256Service gf, byte modulus)
{
    // 1. Коллекция неприводимых полиномов степени 8: ровно 30, согласована с IsIrreducible.
    IReadOnlyList<byte> irreducibles = gf.GetIrreduciblePolynomials();
    if (irreducibles.Count != 30)
        throw new InvalidOperationException($"Ожидалось 30 полиномов, получено {irreducibles.Count}.");

    for (int lowByte = 0; lowByte < 256; lowByte++)
    {
        if (gf.IsIrreducible((byte)lowByte) != irreducibles.Contains((byte)lowByte))
            throw new InvalidOperationException($"Расхождение таблицы неприводимости для 0x{lowByte:X2}.");
    }

    // 2. Каждый неприводимый полином степени 8 раскладывается сам в себя.
    foreach (byte lowByte in irreducibles)
    {
        BinaryPolynomial polynomial = ModulusPolynomial(lowByte);
        IReadOnlyList<BinaryPolynomial> factors = gf.Factorize(polynomial);

        if (factors.Count != 1 || factors[0] != polynomial)
            throw new InvalidOperationException($"Неверное разложение неприводимого полинома {polynomial}.");
    }

    // 3. Разложение произведения восстанавливает исходный полином и его кратности.
    BinaryPolynomial sample = ModulusPolynomial(modulus)
        * BinaryPolynomial.FromExponents(1, 0)
        * BinaryPolynomial.FromExponents(1, 0)
        * BinaryPolynomial.FromExponents(2, 1, 0)
        * BinaryPolynomial.FromExponents(3, 1, 0)
        * BinaryPolynomial.FromExponents(4, 1, 0);

    IReadOnlyList<BinaryPolynomial> sampleFactors = gf.Factorize(sample);
    BinaryPolynomial reconstructed = sampleFactors.Aggregate(
        BinaryPolynomial.One, (accumulator, factor) => accumulator * factor);

    if (reconstructed != sample)
        throw new InvalidOperationException("Произведение множителей не совпало с исходным полиномом.");

    foreach (BinaryPolynomial factor in sampleFactors)
    {
        if (factor.Degree >= 2 && !gf.IsIrreducible(factor))
            throw new InvalidOperationException($"Множитель {factor} не является неприводимым.");
    }

    BinaryPolynomial xPlusOne = BinaryPolynomial.FromExponents(1, 0);
    if (sampleFactors.Count(factor => factor == xPlusOne) != 2)
        throw new InvalidOperationException("Неверно определена кратность множителя (x + 1).");

    // 4. Полный перебор полиномов степеней 1..10: произведение множителей совпадает
    //    с исходным полиномом, а каждый множитель неприводим.
    for (int degree = 1; degree <= 10; degree++)
    {
        uint leadingTerm = 1u << degree;
        uint tailCount = 1u << degree;

        for (uint tail = 0u; tail < tailCount; tail++)
        {
            var polynomial = new BinaryPolynomial(leadingTerm | tail);
            IReadOnlyList<BinaryPolynomial> factors = gf.Factorize(polynomial);

            BinaryPolynomial product = factors.Aggregate(
                BinaryPolynomial.One, (accumulator, factor) => accumulator * factor);

            if (product != polynomial)
                throw new InvalidOperationException($"Разложение {polynomial} не восстанавливает исходный полином.");

            foreach (BinaryPolynomial factor in factors)
            {
                if (factor.Degree >= 2 && !gf.IsIrreducible(factor))
                    throw new InvalidOperationException($"Множитель {factor} полинома {polynomial} приводим.");
            }
        }
    }

    // 5. Все 255 ненулевых элементов обратимы.
    for (int value = 1; value < 256; value++)
    {
        byte a = (byte)value;
        byte inverse = gf.Inverse(a, modulus);

        if (gf.Multiply(a, inverse, modulus) != 1)
            throw new InvalidOperationException($"0x{a:X2} * 0x{inverse:X2} != 1.");
    }

    // 6. Коммутативность умножения на всех парах.
    for (int x = 0; x < 256; x++)
    {
        for (int y = 0; y < 256; y++)
        {
            if (gf.Multiply((byte)x, (byte)y, modulus) != gf.Multiply((byte)y, (byte)x, modulus))
                throw new InvalidOperationException("Умножение не коммутативно.");
        }
    }

    // 7. Эталонные значения FIPS-197.
    if (gf.Multiply(0x57, 0x83, modulus) != 0xC1)
        throw new InvalidOperationException("0x57 * 0x83 != 0xC1.");

    if (gf.Inverse(0x53, modulus) != 0xCA)
        throw new InvalidOperationException("0x53^-1 != 0xCA.");

    // 8. Для каждого приводимого модуля операции обязаны выбрасывать исключение.
    int reducibleCount = 0;

    for (int lowByte = 0; lowByte < 256; lowByte++)
    {
        if (irreducibles.Contains((byte)lowByte))
            continue;

        reducibleCount++;
        ExpectReducibleModulus(() => gf.Multiply(0x57, 0x83, (byte)lowByte), lowByte);
        ExpectReducibleModulus(() => gf.Inverse(0x53, (byte)lowByte), lowByte);
    }

    Console.WriteLine("Самопроверка пройдена:");
    Console.WriteLine($"  • неприводимых полиномов степени 8: {irreducibles.Count};");
    Console.WriteLine($"  • приводимых модулей проверено: {reducibleCount}, все дают {nameof(ReducibleModulusException)};");
    Console.WriteLine("  • каждый неприводимый полином раскладывается сам в себя;");
    Console.WriteLine("  • разложение произведения восстанавливает исходный полином и кратности;");
    Console.WriteLine("  • полный перебор полиномов степеней 1..10 подтвердил корректность разложения;");
    Console.WriteLine("  • все 255 ненулевых элементов обратимы, умножение коммутативно;");
    Console.WriteLine("  • эталонные значения FIPS-197 совпали.");
}

static void ExpectReducibleModulus(Action operation, int modulus)
{
    try
    {
        operation();
    }
    catch (ReducibleModulusException)
    {
        return;
    }

    throw new InvalidOperationException(
        $"Для приводимого модуля 0x{modulus:X2} исключение не было выброшено.");
}

static BinaryPolynomial ModulusPolynomial(byte lowByte) => new((uint)lowByte | 0x100u);
