using System.Numerics;
using System.Text;
using RSA_lab.RSA;
using RSA_lab.RSA.Models;

namespace RSA_tests;

[TestClass]
public class RSAFileEncryptionTests
{
    private const int TestBitLength = 64;
    private const double TestProbability = 0.99;

    private static readonly Lazy<RsaService> Rsa = new(() =>
        new RsaService(RsaService.PrimalityTestType.MillerRabin, TestProbability, TestBitLength));

    private static readonly Lazy<RsaKeyPair> Keys = new(() => Rsa.Value.GenerateKeyPair());

    private string _tempDir = null!;

    [TestInitialize]
    public void Initialize()
    {
        _tempDir = Path.Combine(
            Path.GetTempPath(),
            "RSAFileEncryptionTests_" + Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(_tempDir);
    }

    [TestCleanup]
    public void Cleanup()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [TestMethod]
    public void BlockSizes_AreDerivedFromModulusBitLength()
    {
        BigInteger n = Keys.Value.Public.N;
        int b = (int)n.GetBitLength();

        int plainSize = RSAFileEncryption.GetPlainBlockSize(n);
        int cipherSize = RSAFileEncryption.GetCipherBlockSize(n);

        Assert.AreEqual((b - 1) / 8, plainSize);
        Assert.AreEqual((b + 7) / 8, cipherSize);
        Assert.IsTrue(plainSize > 0);
        Assert.IsTrue(cipherSize >= plainSize);

        BigInteger maxPlainValue = (BigInteger.One << (plainSize * 8)) - 1;
        Assert.IsTrue(maxPlainValue < n, "Любой открытый блок должен быть меньше N.");
        Assert.IsTrue(BigInteger.One << b > n, "N должно помещаться в B бит.");
        Assert.IsTrue(BigInteger.One << (cipherSize * 8) > n, "Шифрованный блок должен вмещать N.");
    }

    [TestMethod]
    public async Task RoundTrip_AllEdgeCases()
    {
        var service = new RSAFileEncryption(Rsa.Value);
        var keyPair = Keys.Value;
        int plainSize = RSAFileEncryption.GetPlainBlockSize(keyPair.Public.N);
        int cipherSize = RSAFileEncryption.GetCipherBlockSize(keyPair.Public.N);

        var cases = new List<(string Name, byte[] Data)>
        {
            ("empty", Array.Empty<byte>()),
            ("one_byte", new byte[] { 0x42 }),
            ("block_minus_one", Pattern(plainSize - 1)),
            ("exact_block", Pattern(plainSize)),
            ("block_plus_one", Pattern(plainSize + 1)),
            ("two_blocks", Pattern(plainSize * 2)),
            ("all_zeros", new byte[plainSize * 2]),
            ("ends_with_marker", new byte[] { 0x01, 0x80, 0x00, 0x80 }),
            ("utf8_text", Encoding.UTF8.GetBytes("Привет, RSA file! Hello, block cipher!")),
            ("random_5000", RandomBytes(5000, seed: 42))
        };

        foreach (var (name, data) in cases)
        {
            string inputPath = Path.Combine(_tempDir, $"{name}.in");
            string encryptedPath = Path.Combine(_tempDir, $"{name}.enc");
            string decryptedPath = Path.Combine(_tempDir, $"{name}.dec");

            await File.WriteAllBytesAsync(inputPath, data);
            await service.EncryptFileAsync(inputPath, encryptedPath, keyPair);
            await service.DecryptFileAsync(encryptedPath, decryptedPath, keyPair);

            byte[] actual = await File.ReadAllBytesAsync(decryptedPath);
            CollectionAssert.AreEqual(data, actual, $"Round-trip failed for case '{name}'.");

            long expectedBlocks = data.Length / plainSize + 1;
            long expectedCipherLength = expectedBlocks * cipherSize;
            Assert.AreEqual(
                expectedCipherLength,
                new FileInfo(encryptedPath).Length,
                $"Unexpected ciphertext length for case '{name}'.");
        }
    }

    [TestMethod]
    public async Task Decrypt_EmptyCipherFile_ThrowsInvalidData()
    {
        var service = new RSAFileEncryption(Rsa.Value);
        string inputPath = Path.Combine(_tempDir, "empty.enc");
        string outputPath = Path.Combine(_tempDir, "empty.dec");
        await File.WriteAllBytesAsync(inputPath, Array.Empty<byte>());

        await Assert.ThrowsExactlyAsync<InvalidDataException>(
            () => service.DecryptFileAsync(inputPath, outputPath, Keys.Value));
    }

    [TestMethod]
    public async Task Decrypt_CipherFileNotAlignedToBlockSize_ThrowsInvalidData()
    {
        var service = new RSAFileEncryption(Rsa.Value);
        string inputPath = Path.Combine(_tempDir, "broken.enc");
        string outputPath = Path.Combine(_tempDir, "broken.dec");
        await File.WriteAllBytesAsync(inputPath, new byte[3]);

        await Assert.ThrowsExactlyAsync<InvalidDataException>(
            () => service.DecryptFileAsync(inputPath, outputPath, Keys.Value));
    }

    private static byte[] Pattern(int length)
    {
        var result = new byte[length];
        for (int i = 0; i < length; i++)
            result[i] = (byte)(i * 31 + 7);
        return result;
    }

    private static byte[] RandomBytes(int length, int seed)
    {
        var result = new byte[length];
        new Random(seed).NextBytes(result);
        return result;
    }
}
