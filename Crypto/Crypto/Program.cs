using Crypto.Core.BitOperations;
using Crypto.DES;
using System;
using Rijndael.Gf256;
using Rijndael.Gf256.Implementations;
using Rijndael.Core;
// TODO чтение из файла не полностью(блоками)

class Program
{
    private static readonly int[] IP =
{
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

    static void Main()
    {
        var gf = new Gf256Service();

        for (uint i = 2; i < 5; i++)
        {
            var p = new BinaryPolynomial(i);
            Console.WriteLine($"i = {i}, p = {p}, isIrredictable = {gf.IsIrreducible(p)}");
        }

        var f = new DesRoundFunction();

        byte[] r0 = { 0xF0, 0xAA, 0xF0, 0xAA };
        byte[] k1 = { 0x1B, 0x02, 0xEF, 0xFC, 0x70, 0x72 };

        byte[] result = f.Transform(r0, k1);
        byte[] tar = new byte[] { 0x23, 0x4A, 0xA9, 0xBB };
        for (int i = 0; i < 4; i++)
        {
            Console.WriteLine($"{result[i]} <=> {tar[i]}");
        }
    }
}