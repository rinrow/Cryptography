using System.Numerics;
using DH.Core;

namespace DH_tests;

[TestClass]
public sealed class EulerPhiTests
{
    [TestMethod]
    [DataRow(2, 1)]
    [DataRow(3, 2)]
    [DataRow(4, 2)]
    [DataRow(5, 4)]
    [DataRow(9, 6)]
    [DataRow(10, 4)]
    [DataRow(36, 12)]
    [DataRow(97, 96)]
    [DataRow(100, 40)]
    [DataRow(1000, 400)]
    [DataRow(100000, 40000)]
    public void EulerPhi_KnownValues(int n, int expected)
    {
        Assert.AreEqual(new BigInteger(expected), IntegerMath.EulerPhi(n));
    }

    [TestMethod]
    public void EulerPhi_One_ReturnsOne()
    {
        Assert.AreEqual(BigInteger.One, IntegerMath.EulerPhi(BigInteger.One));
    }

    [TestMethod]
    public void EulerPhi_Zero_Throws()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
        {
            _ = IntegerMath.EulerPhi(BigInteger.Zero);
        });
    }
}
