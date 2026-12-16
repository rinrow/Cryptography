using RSA_lab.RSA.Models;

namespace RSA_lab.RSA.Interfaces;

/// <summary>
/// Блочное шифрование/дешифрование файлов произвольной структуры с помощью RSA.
/// </summary>
public interface IRsaFileEncryption
{
    /// <summary>
    /// Зашифровать файл открытым ключом.
    /// </summary>
    Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        RsaPublicKey publicKey,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Расшифровать файл закрытым ключом.
    /// </summary>
    Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        RsaPrivateKey privateKey,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Зашифровать файл, используя открытый ключ из пары.
    /// </summary>
    Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        RsaKeyPair keyPair,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Расшифровать файл, используя закрытый ключ из пары.
    /// </summary>
    Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        RsaKeyPair keyPair,
        CancellationToken cancellationToken = default);
}
