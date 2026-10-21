using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;

namespace RSA_lab.Services.Interfaces;

/// <summary>
/// Компонентный функционал для символов Лежандра и Якоби.
/// Stateless: реализации не хранят состояния между вызовами.
/// </summary>
public interface IQuadraticResidueService
{
    /// <summary>
    /// Символ Лежандра (a/p). Требует: p — нечётное простое, p > 2.
    /// Возвращает -1, 0 или 1.
    /// </summary>
    int Legendre(BigInteger a, BigInteger p);

    /// <summary>
    /// Символ Якоби (a/n). Требует: n — нечётное положительное.
    /// Возвращает -1, 0 или 1.
    /// </summary>
    int Jacobi(BigInteger a, BigInteger n);
}
