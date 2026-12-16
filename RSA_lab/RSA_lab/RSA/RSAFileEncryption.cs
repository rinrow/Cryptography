using System.Numerics;
using RSA_lab.RSA.Interfaces;
using RSA_lab.RSA.Models;

namespace RSA_lab.RSA;

/// <summary>
/// Блочное шифрование и дешифрование файлов произвольной структуры с помощью RSA.
///
/// Размеры блоков:
///     B = bitlen(N);
///     размер открытого блока = floor((B - 1) / 8) байт;
///     размер шифрованного блока = ceil(B / 8) байт.
///
/// Открытый блок занимает не более B - 1 бит, поэтому его числовое значение
/// всегда меньше модуля N (у которого ровно B бит).
/// Шифртекст c = m^e mod N всегда меньше N &lt; 2^B, поэтому для него достаточно
/// B бит (а не B + 1); при записи в файл блок дополняется ведущими нулями
/// до фиксированной ширины ceil(B / 8) байт.
///
/// Последний блок открытого текста дополняется маркером 0x80 и нулями
/// (эквивалент добавления одного бита 1 и нулей до границы блока).
/// Это позволяет при расшифровании восстановить исходную длину последнего
/// блока без отдельного заголовка файла. Если размер файла кратен размеру
/// блока, добавляется отдельный блок, состоящий только из padding.
/// </summary>
public sealed class RSAFileEncryption : IRsaFileEncryption
{
    private const byte PaddingMarker = 0x80;
    private const int TargetBatchBytes = 1024 * 1024;

    private readonly IRsaService _rsa;
    private readonly int _maxDegreeOfParallelism;

    public RSAFileEncryption(IRsaService rsaService, int? maxDegreeOfParallelism = null)
    {
        _rsa = rsaService ?? throw new ArgumentNullException(nameof(rsaService));
        _maxDegreeOfParallelism = maxDegreeOfParallelism is > 0
            ? maxDegreeOfParallelism.Value
            : Environment.ProcessorCount;
    }

    /// <summary>
    /// Размер открытого блока в байтах: наибольшее целое число байт,
    /// помещающееся в B - 1 бит.
    /// </summary>
    public static int GetPlainBlockSize(BigInteger modulus)
    {
        int blockSize = (GetModulusBitLength(modulus) - 1) / 8;
        if (blockSize < 1)
            throw new ArgumentOutOfRangeException(
                nameof(modulus),
                "Модуль слишком мал: для блочного шифрования нужен хотя бы один байт в блоке.");

        return blockSize;
    }

    /// <summary>
    /// Размер шифрованного блока в байтах: минимальное целое число байт,
    /// вмещающее любое значение меньше 2^B.
    /// </summary>
    public static int GetCipherBlockSize(BigInteger modulus)
        => (GetModulusBitLength(modulus) + 7) / 8;

    private static int GetModulusBitLength(BigInteger modulus)
    {
        if (modulus <= 0)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль N должен быть положительным.");

        long bits = modulus.GetBitLength();
        if (bits > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Слишком большая битовая длина модуля.");

        return (int)bits;
    }

    public Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        RsaKeyPair keyPair,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        return EncryptFileAsync(inputPath, outputPath, keyPair.Public, cancellationToken);
    }

    public Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        RsaKeyPair keyPair,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        return DecryptFileAsync(inputPath, outputPath, keyPair.Private, cancellationToken);
    }

    public async Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        RsaPublicKey publicKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(publicKey);

        int plainBlockSize = GetPlainBlockSize(publicKey.N);
        int cipherBlockSize = GetCipherBlockSize(publicKey.N);

        await using var input = new FileStream(
            inputPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        long fileLength = input.Length;
        long fullBlocks = fileLength / plainBlockSize;
        int lastPartialLength = (int)(fileLength % plainBlockSize);

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        int batchBlocks = Math.Max(1, TargetBatchBytes / plainBlockSize);
        byte[] plainBuffer = new byte[batchBlocks * plainBlockSize];

        var parallelOptions = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = _maxDegreeOfParallelism
        };

        long remainingFullBlocks = fullBlocks;
        while (remainingFullBlocks > 0)
        {
            int blocksInBatch = (int)Math.Min(batchBlocks, remainingFullBlocks);
            int bytesToRead = blocksInBatch * plainBlockSize;
            await input.ReadExactlyAsync(plainBuffer.AsMemory(0, bytesToRead), cancellationToken);

            byte[][] cipherBlocks = new byte[blocksInBatch][];
            await Task.Run(() =>
            {
                Parallel.For(0, blocksInBatch, parallelOptions, i =>
                {
                    var block = plainBuffer.AsSpan(i * plainBlockSize, plainBlockSize);
                    cipherBlocks[i] = EncryptBlock(block, publicKey, cipherBlockSize);
                });
            }, cancellationToken);

            for (int i = 0; i < blocksInBatch; i++)
                await output.WriteAsync(cipherBlocks[i], cancellationToken);

            remainingFullBlocks -= blocksInBatch;
        }

        // Последний блок: остаток файла + padding-маркер 0x80.
        // Если файл кратен размеру блока, получается отдельный padding-блок.
        byte[] lastBlock = new byte[plainBlockSize];
        if (lastPartialLength > 0)
            await input.ReadExactlyAsync(lastBlock.AsMemory(0, lastPartialLength), cancellationToken);
        lastBlock[lastPartialLength] = PaddingMarker;

        byte[] lastCipherBlock = EncryptBlock(lastBlock, publicKey, cipherBlockSize);
        await output.WriteAsync(lastCipherBlock, cancellationToken);
    }

    public async Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        RsaPrivateKey privateKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(privateKey);

        int plainBlockSize = GetPlainBlockSize(privateKey.N);
        int cipherBlockSize = GetCipherBlockSize(privateKey.N);

        await using var input = new FileStream(
            inputPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        long cipherLength = input.Length;
        if (cipherLength == 0)
            throw new InvalidDataException("Зашифрованный файл пуст.");

        if (cipherLength % cipherBlockSize != 0)
            throw new InvalidDataException(
                $"Размер зашифрованного файла ({cipherLength} байт) не кратен размеру блока ({cipherBlockSize} байт).");

        long blockCount = cipherLength / cipherBlockSize;
        long fullDataBlocks = blockCount - 1; // последний блок всегда содержит padding

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        int batchBlocks = Math.Max(1, TargetBatchBytes / cipherBlockSize);
        byte[] cipherBuffer = new byte[batchBlocks * cipherBlockSize];

        var parallelOptions = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = _maxDegreeOfParallelism
        };

        long remainingFullBlocks = fullDataBlocks;
        while (remainingFullBlocks > 0)
        {
            int blocksInBatch = (int)Math.Min(batchBlocks, remainingFullBlocks);
            int bytesToRead = blocksInBatch * cipherBlockSize;
            await input.ReadExactlyAsync(cipherBuffer.AsMemory(0, bytesToRead), cancellationToken);

            byte[][] plainBlocks = new byte[blocksInBatch][];
            await Task.Run(() =>
            {
                Parallel.For(0, blocksInBatch, parallelOptions, i =>
                {
                    var block = cipherBuffer.AsSpan(i * cipherBlockSize, cipherBlockSize);
                    plainBlocks[i] = DecryptBlock(block, privateKey, plainBlockSize);
                });
            }, cancellationToken);

            for (int i = 0; i < blocksInBatch; i++)
                await output.WriteAsync(plainBlocks[i], cancellationToken);

            remainingFullBlocks -= blocksInBatch;
        }

        // Последний блок: убираем padding и записываем только исходные байты.
        byte[] lastCipherBlock = new byte[cipherBlockSize];
        await input.ReadExactlyAsync(lastCipherBlock, cancellationToken);
        byte[] lastPlainBlock = DecryptBlock(lastCipherBlock, privateKey, plainBlockSize);
        int lastDataLength = GetUnpaddedLength(lastPlainBlock);
        if (lastDataLength > 0)
            await output.WriteAsync(lastPlainBlock.AsMemory(0, lastDataLength), cancellationToken);
    }

    private byte[] EncryptBlock(ReadOnlySpan<byte> block, RsaPublicKey publicKey, int cipherBlockSize)
    {
        var message = new BigInteger(block, isUnsigned: true, isBigEndian: true);
        if (message >= publicKey.N)
            throw new ArgumentException("Блок больше модуля RSA. Уменьшите размер открытого блока.", nameof(block));

        // RsaService работает с little-endian представлением BigInteger.
        byte[] messageLe = message.ToByteArray(isUnsigned: true);
        byte[] cipherLe = _rsa.Encrypt(messageLe, publicKey);
        var cipher = new BigInteger(cipherLe, isUnsigned: true);

        byte[] result = new byte[cipherBlockSize];
        WriteBigEndianFixed(cipher, result);
        return result;
    }

    private byte[] DecryptBlock(ReadOnlySpan<byte> cipherBlock, RsaPrivateKey privateKey, int plainBlockSize)
    {
        var cipher = new BigInteger(cipherBlock, isUnsigned: true, isBigEndian: true);
        byte[] cipherLe = cipher.ToByteArray(isUnsigned: true);
        byte[] messageLe = _rsa.Decrypt(cipherLe, privateKey);
        var message = new BigInteger(messageLe, isUnsigned: true);

        byte[] result = new byte[plainBlockSize];
        WriteBigEndianFixed(message, result);
        return result;
    }

    private static void WriteBigEndianFixed(BigInteger value, Span<byte> destination)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length > destination.Length)
            throw new InvalidDataException(
                $"Восстановленное значение не помещается в блок из {destination.Length} байт. " +
                "Вероятно, использован неправильный ключ или файл повреждён.");

        destination.Clear();
        bytes.CopyTo(destination[(destination.Length - bytes.Length)..]);
    }

    private static int GetUnpaddedLength(ReadOnlySpan<byte> block)
    {
        int index = block.Length - 1;
        while (index >= 0 && block[index] == 0x00)
            index--;

        if (index < 0 || block[index] != PaddingMarker)
            throw new InvalidDataException(
                "Некорректный padding последнего блока. " +
                "Вероятно, использован неправильный ключ или файл повреждён.");

        return index;
    }
}
