namespace RSA_lab.PrimalityTests;

public interface IProbabilisticPrimalityTest
{
    /// <summary>
    /// Выполнить вероятностный тест простоты.
    /// </summary>
    /// <param name="parameters">Кандидат и минимальная вероятность простоты.</param>
    /// <returns>Вердикт, число выполненных раундов и достигнутая вероятность.</returns>
    /// <exception cref="ArgumentNullException">Если parameters == null.</exception>
    PrimalityTestResult Test(PrimalityTestParameters parameters);
}