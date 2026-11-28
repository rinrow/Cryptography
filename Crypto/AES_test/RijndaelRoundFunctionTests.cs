using Crypto.Core.Interfaces;
using Crypto.Rijndael;
using Rijndael.Gf256.Implementations;
using AES_test.Helpers;

namespace AES_test;

[TestClass]
public sealed class RijndaelRoundFunctionTests
{
    private const byte AesModulus = 0x1B;

    private static readonly int[] BlockBits = [128, 192, 256];

    // ------------------------------------------------------------------
    // SubBytes / InvSubBytes
    // ------------------------------------------------------------------

    [TestMethod]
    public void SubBytes_AppliesSBoxToEveryByte()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] state = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        byte[] expected = RijndaelReference.SubBytes(state, AesModulus);

        round.SubBytes(state);

        CollectionAssert.AreEqual(expected, state);
    }

    [TestMethod]
    public void InvSubBytes_RestoresSubBytes_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits);
            byte[] snapshot = (byte[])state.Clone();

            round.SubBytes(state);
            round.InvSubBytes(state);

            CollectionAssert.AreEqual(snapshot, state, $"block = {bits}");
        }
    }

    [TestMethod]
    public void SubBytes_KnownValues()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] state = new byte[16];
        state[0] = 0x00;
        state[1] = 0x01;
        state[2] = 0x53;
        state[3] = 0xFF;

        round.SubBytes(state);

        Assert.AreEqual((byte)0x63, state[0]);
        Assert.AreEqual((byte)0x7C, state[1]);
        Assert.AreEqual((byte)0xED, state[2]);
        Assert.AreEqual((byte)0x16, state[3]);
    }

    // ------------------------------------------------------------------
    // ShiftRows / InvShiftRows
    // ------------------------------------------------------------------

    [TestMethod]
    public void ShiftRows_Block128_MatchesFipsLayout()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] state = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();

        round.ShiftRows(state);

        byte[] expected =
            [0x00, 0x05, 0x0A, 0x0F,
             0x04, 0x09, 0x0E, 0x03,
             0x08, 0x0D, 0x02, 0x07,
             0x0C, 0x01, 0x06, 0x0B];

        CollectionAssert.AreEqual(expected, state);
    }

    [TestMethod]
    public void ShiftRows_UsesCorrectOffsets_ForAllBlockSizes()
    {
        // Сдвиги строк: Nb = 4 и 6 -> 0,1,2,3; Nb = 8 -> 0,1,3,4.
        int[][] offsets =
        [
            [0, 1, 2, 3],
            [0, 1, 2, 3],
            [0, 1, 3, 4],
        ];

        for (int index = 0; index < BlockBits.Length; index++)
        {
            int bits = BlockBits[index];
            int nb = bits / 32;
            int[] shift = offsets[index];

            var round = new RijndaelRoundFunction(bits);
            byte[] state = new byte[4 * nb];

            for (int row = 0; row < 4; row++)
                for (int column = 0; column < nb; column++)
                    state[row + 4 * column] = (byte)column;

            round.ShiftRows(state);

            for (int row = 0; row < 4; row++)
                for (int column = 0; column < nb; column++)
                    Assert.AreEqual(
                        (byte)((column + shift[row]) % nb),
                        state[row + 4 * column],
                        $"block = {bits}, row = {row}, column = {column}");
        }
    }

    [TestMethod]
    public void ShiftRows_MatchesReference_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 1);
            byte[] expected = RijndaelReference.ShiftRows(state, bits / 8);

            round.ShiftRows(state);

            CollectionAssert.AreEqual(expected, state, $"block = {bits}");
        }
    }

    [TestMethod]
    public void InvShiftRows_RestoresShiftRows_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 2);
            byte[] snapshot = (byte[])state.Clone();

            round.ShiftRows(state);
            round.InvShiftRows(state);

            CollectionAssert.AreEqual(snapshot, state, $"block = {bits}");
        }
    }

    // ------------------------------------------------------------------
    // MixColumns / InvMixColumns
    // ------------------------------------------------------------------

    [TestMethod]
    public void MixColumns_KnownFipsColumn()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] state = new byte[16];
        state[0] = 0xDB;
        state[1] = 0x13;
        state[2] = 0x53;
        state[3] = 0x45;

        round.MixColumns(state);

        Assert.AreEqual((byte)0x8E, state[0]);
        Assert.AreEqual((byte)0x4D, state[1]);
        Assert.AreEqual((byte)0xA1, state[2]);
        Assert.AreEqual((byte)0xBC, state[3]);
    }

    [TestMethod]
    public void MixColumns_MatchesReference_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 3);
            byte[] expected = RijndaelReference.MixColumns(state, bits / 8, AesModulus);

            round.MixColumns(state);

            CollectionAssert.AreEqual(expected, state, $"block = {bits}");
        }
    }

    [TestMethod]
    public void InvMixColumns_MatchesReference_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 4);
            byte[] expected = RijndaelReference.InvMixColumns(state, bits / 8, AesModulus);

            round.InvMixColumns(state);

            CollectionAssert.AreEqual(expected, state, $"block = {bits}");
        }
    }

    [TestMethod]
    public void InvMixColumns_RestoresMixColumns_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 5);
            byte[] snapshot = (byte[])state.Clone();

            round.MixColumns(state);
            round.InvMixColumns(state);

            CollectionAssert.AreEqual(snapshot, state, $"block = {bits}");
        }
    }

    [TestMethod]
    public void MixColumns_UsesConfiguredModulus()
    {
        var aes = new RijndaelRoundFunction(128, modulus: 0x1B);
        var other = new RijndaelRoundFunction(128, modulus: 0x1D);
        byte[] state = CreateState(16, seed: 77);

        byte[] aesState = (byte[])state.Clone();
        byte[] otherState = (byte[])state.Clone();

        aes.MixColumns(aesState);
        other.MixColumns(otherState);

        CollectionAssert.AreNotEqual(aesState, otherState);
        CollectionAssert.AreEqual(
            RijndaelReference.MixColumns(state, 16, 0x1D),
            otherState);
    }

    // ------------------------------------------------------------------
    // AddRoundKey
    // ------------------------------------------------------------------

    [TestMethod]
    public void AddRoundKey_IsBytewiseXor()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] state = CreateState(16, seed: 10);
        byte[] roundKey = CreateState(16, seed: 20);
        byte[] expected = state.Zip(roundKey, (a, b) => (byte)(a ^ b)).ToArray();

        RijndaelRoundFunction.AddRoundKey(state, roundKey);

        CollectionAssert.AreEqual(expected, state);
    }

    [TestMethod]
    public void AddRoundKey_IsItsOwnInverse()
    {
        byte[] state = CreateState(32, seed: 11);
        byte[] snapshot = (byte[])state.Clone();
        byte[] roundKey = CreateState(32, seed: 12);

        RijndaelRoundFunction.AddRoundKey(state, roundKey);
        RijndaelRoundFunction.AddRoundKey(state, roundKey);

        CollectionAssert.AreEqual(snapshot, state);
    }

    [TestMethod]
    public void AddRoundKey_LengthMismatch_Throws()
    {
        byte[] state = new byte[16];

        Assert.Throws<ArgumentException>(
            () => RijndaelRoundFunction.AddRoundKey(state, new byte[15]));
    }

    // ------------------------------------------------------------------
    // Полный раунд
    // ------------------------------------------------------------------

    [TestMethod]
    public void Transform_MatchesReference_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 6);
            byte[] roundKey = CreateState(bits / 8, seed: bits + 7);

            byte[] actual = round.Transform(state, roundKey);
            byte[] expected = RijndaelReference.Round(state, roundKey, bits / 8, AesModulus);

            CollectionAssert.AreEqual(expected, actual, $"block = {bits}");
        }
    }

    [TestMethod]
    public void InverseTransform_MatchesReference_ForAllBlockSizes()
    {
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 8);
            byte[] roundKey = CreateState(bits / 8, seed: bits + 9);

            byte[] actual = round.InverseTransform(state, roundKey);
            byte[] expected = RijndaelReference.InverseRound(
                state, roundKey, bits / 8, AesModulus);

            CollectionAssert.AreEqual(expected, actual, $"block = {bits}");
        }
    }

    [TestMethod]
    public void InverseTransform_IsInverseOfItsOwnRoundComposition()
    {
        // InverseTransform — стандартный обратный раунд:
        //   InvShiftRows -> InvSubBytes -> AddRoundKey -> InvMixColumns.
        // Он обратен композиции MixColumns -> AddRoundKey -> SubBytes -> ShiftRows,
        // а не Transform (у прямого раунда другой порядок операций).
        foreach (int bits in BlockBits)
        {
            var round = new RijndaelRoundFunction(bits);
            byte[] state = CreateState(bits / 8, seed: bits + 10);
            byte[] roundKey = CreateState(bits / 8, seed: bits + 11);

            byte[] forward = (byte[])state.Clone();
            round.MixColumns(forward);
            RijndaelRoundFunction.AddRoundKey(forward, roundKey);
            round.SubBytes(forward);
            round.ShiftRows(forward);

            byte[] restored = round.InverseTransform(forward, roundKey);

            CollectionAssert.AreEqual(state, restored, $"block = {bits}");
        }
    }

    [TestMethod]
    public void Transform_DoesNotMutateInputs()
    {
        var round = new RijndaelRoundFunction(256);
        byte[] state = CreateState(32, seed: 13);
        byte[] roundKey = CreateState(32, seed: 14);
        byte[] stateSnapshot = (byte[])state.Clone();
        byte[] keySnapshot = (byte[])roundKey.Clone();

        _ = round.Transform(state, roundKey);

        CollectionAssert.AreEqual(stateSnapshot, state);
        CollectionAssert.AreEqual(keySnapshot, roundKey);
    }

    // ------------------------------------------------------------------
    // Свойства и ошибки
    // ------------------------------------------------------------------

    [TestMethod]
    public void BlockSizeAndModulus_AreExposed()
    {
        var round = new RijndaelRoundFunction(192, modulus: 0x1D);

        Assert.AreEqual(24, round.BlockSizeBytes);
        Assert.AreEqual((byte)0x1D, round.Modulus);
    }

    [TestMethod]
    public void RoundFunction_IsUsableThroughIRoundFunction()
    {
        IRoundFunction round = new RijndaelRoundFunction(128);
        byte[] state = CreateState(16, seed: 15);
        byte[] roundKey = CreateState(16, seed: 16);

        byte[] actual = round.Transform(state, roundKey);

        CollectionAssert.AreEqual(
            RijndaelReference.Round(state, roundKey, 16, AesModulus),
            actual);
    }

    [TestMethod]
    public void Transform_NullBlock_Throws()
    {
        var round = new RijndaelRoundFunction(128);

        Assert.Throws<ArgumentNullException>(() => round.Transform(null!, new byte[16]));
    }

    [TestMethod]
    public void Transform_NullRoundKey_Throws()
    {
        var round = new RijndaelRoundFunction(128);

        Assert.Throws<ArgumentNullException>(() => round.Transform(new byte[16], null!));
    }

    [TestMethod]
    public void Transform_WrongBlockLength_Throws()
    {
        var round = new RijndaelRoundFunction(128);

        Assert.Throws<ArgumentException>(() => round.Transform(new byte[15], new byte[16]));
        Assert.Throws<ArgumentException>(() => round.Transform(new byte[17], new byte[16]));
    }

    [TestMethod]
    public void Transform_WrongRoundKeyLength_Throws()
    {
        var round = new RijndaelRoundFunction(128);

        Assert.Throws<ArgumentException>(() => round.Transform(new byte[16], new byte[15]));
    }

    [TestMethod]
    public void IndividualTransforms_WrongStateLength_Throw()
    {
        var round = new RijndaelRoundFunction(128);
        byte[] wrong = new byte[15];

        Assert.Throws<ArgumentException>(() => round.SubBytes(wrong));
        Assert.Throws<ArgumentException>(() => round.InvSubBytes(wrong));
        Assert.Throws<ArgumentException>(() => round.ShiftRows(wrong));
        Assert.Throws<ArgumentException>(() => round.InvShiftRows(wrong));
        Assert.Throws<ArgumentException>(() => round.MixColumns(wrong));
        Assert.Throws<ArgumentException>(() => round.InvMixColumns(wrong));
    }

    [TestMethod]
    public void Constructor_InvalidBlockSize_Throws()
    {
        Assert.Throws<ArgumentException>(() => new RijndaelRoundFunction(64));
        Assert.Throws<ArgumentException>(() => new RijndaelRoundFunction(512));
    }

    [TestMethod]
    public void Constructor_SBoxModulusMismatch_Throws()
    {
        var sBoxes = new RijndaelSBoxes(new Gf256Service(), 0x1D);

        Assert.Throws<ArgumentException>(
            () => new RijndaelRoundFunction(128, modulus: 0x1B, sBoxes: sBoxes));
    }

    // ------------------------------------------------------------------
    // Вспомогательные методы
    // ------------------------------------------------------------------

    private static byte[] CreateState(int length, int seed)
    {
        var state = new byte[length];
        uint value = (uint)seed * 2654435761u + 1u;

        for (int i = 0; i < length; i++)
        {
            value = value * 1664525u + 1013904223u;
            state[i] = (byte)(value >> 24);
        }

        return state;
    }
}
