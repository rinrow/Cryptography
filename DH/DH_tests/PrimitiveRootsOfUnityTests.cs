using System.Numerics;
using DH.Core;
using DH.PrimitiveRoots;

namespace DH_tests;

[TestClass]
public sealed class PrimitiveRootsOfUnityTests
{
    [TestMethod]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(9)]
    [DataRow(10)]
    [DataRow(14)]
    [DataRow(18)]
    [DataRow(25)]
    [DataRow(27)]
    [DataRow(49)]
    [DataRow(50)]
    [DataRow(98)]
    [DataRow(121)]
    [DataRow(125)]
    [DataRow(242)]
    [DataRow(250)]
    [DataRow(338)]
    [DataRow(343)]
    [DataRow(578)]
    [DataRow(625)]
    public void CyclicModuli_HavePhiPhiRoots(int nValue)
    {
        BigInteger n = nValue;

        Assert.IsTrue(PrimitiveRootsOfUnity.HasPrimitiveRootsOfUnity(n));

        List<BigInteger> roots = PrimitiveRootsOfUnity
            .FindPrimitiveRootsOfUnity(n)
            .ToList();

        BigInteger phi = IntegerMath.EulerPhi(n);
        BigInteger expectedCount = IntegerMath.EulerPhi(phi);

        Assert.AreEqual(expectedCount, new BigInteger(roots.Count));
        Assert.AreEqual(roots.Count, roots.Distinct().Count());

        foreach (BigInteger root in roots)
        {
            AssertIsPrimitiveRoot(root, n);
        }
    }

    [TestMethod]
    [DataRow(8)]
    [DataRow(12)]
    [DataRow(15)]
    [DataRow(16)]
    [DataRow(20)]
    [DataRow(24)]
    [DataRow(30)]
    [DataRow(45)]
    [DataRow(63)]
    [DataRow(100)]
    [DataRow(105)]
    [DataRow(1000)]
    public void NonCyclicModuli_HaveNoRoots(int nValue)
    {
        BigInteger n = nValue;

        Assert.IsFalse(PrimitiveRootsOfUnity.HasPrimitiveRootsOfUnity(n));
        Assert.AreEqual(0, PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(n).Count());
    }

    [TestMethod]
    public void AllModuliUpTo300_SatisfyBasicProperties()
    {
        for (int nValue = 2; nValue <= 300; nValue++)
        {
            BigInteger n = nValue;
            bool exists = PrimitiveRootsOfUnity.HasPrimitiveRootsOfUnity(n);
            List<BigInteger> roots = PrimitiveRootsOfUnity
                .FindPrimitiveRootsOfUnity(n)
                .ToList();

            if (!exists)
            {
                Assert.IsEmpty(roots, $"Для n = {n} корней быть не должно.");
                continue;
            }

            BigInteger phi = IntegerMath.EulerPhi(n);
            Assert.AreEqual(
                IntegerMath.EulerPhi(phi),
                new BigInteger(roots.Count),
                $"Неверное количество корней для n = {n}.");

            foreach (BigInteger root in roots)
            {
                AssertIsPrimitiveRoot(root, n);
            }
        }
    }

    [TestMethod]
    public void AllModuliUpTo200_MatchBruteForceDefinition()
    {
        for (int nValue = 2; nValue <= 200; nValue++)
        {
            BigInteger n = nValue;
            BigInteger phi = IntegerMath.EulerPhi(n);
            var expected = new List<BigInteger>();

            for (BigInteger candidate = BigInteger.One; candidate < n; candidate++)
            {
                if (IntegerMath.Gcd(candidate, n) != BigInteger.One)
                {
                    continue;
                }

                if (BigInteger.ModPow(candidate, phi, n) != BigInteger.One)
                {
                    continue;
                }

                bool isPrimitive = true;
                foreach (BigInteger prime in IntegerMath.DistinctPrimeFactors(phi))
                {
                    if (BigInteger.ModPow(candidate, phi / prime, n) == BigInteger.One)
                    {
                        isPrimitive = false;
                        break;
                    }
                }

                if (isPrimitive)
                {
                    expected.Add(candidate);
                }
            }

            List<BigInteger> actual = PrimitiveRootsOfUnity
                .FindPrimitiveRootsOfUnity(n)
                .OrderBy(x => x)
                .ToList();

            CollectionAssert.AreEqual(
                expected,
                actual,
                $"Набор первообразных корней не совпал для n = {n}.");
        }
    }

    [TestMethod]
    public void SmallModuli_ReturnExpectedRoots()
    {
        CollectionAssert.AreEqual(
            new BigInteger[] { 1 },
            PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(2).OrderBy(x => x).ToArray());

        CollectionAssert.AreEqual(
            new BigInteger[] { 3 },
            PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(4).OrderBy(x => x).ToArray());

        CollectionAssert.AreEqual(
            new BigInteger[] { 2, 3 },
            PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(5).OrderBy(x => x).ToArray());

        CollectionAssert.AreEqual(
            new BigInteger[] { 2, 5 },
            PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(9).OrderBy(x => x).ToArray());

        CollectionAssert.AreEqual(
            new BigInteger[] { 3, 7 },
            PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(10).OrderBy(x => x).ToArray());
    }

    [TestMethod]
    public void FindPrimitiveRootsOfUnity_NLessThanTwo_Throws()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
        {
            _ = PrimitiveRootsOfUnity.FindPrimitiveRootsOfUnity(1);
        });
    }

    private static void AssertIsPrimitiveRoot(BigInteger root, BigInteger n)
    {
        BigInteger phi = IntegerMath.EulerPhi(n);

        Assert.AreEqual(
            BigInteger.One,
            BigInteger.ModPow(root, phi, n),
            $"g^{phi} != 1 (mod {n}) для g = {root}.");

        foreach (BigInteger prime in IntegerMath.DistinctPrimeFactors(phi))
        {
            Assert.AreNotEqual(
                BigInteger.One,
                BigInteger.ModPow(root, phi / prime, n),
                $"g^(phi/{prime}) == 1 (mod {n}) для g = {root}.");
        }
    }
}
