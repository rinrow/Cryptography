using Crypto.Core.Interfaces;
using Crypto.DES;

namespace Crypto.TripleDES;

/// <summary>
/// Triple DES (3DES) в режиме EDE с тремя ключами.
///
/// Ключ: 24 байта = K_1 || K_2 || K_3 (по 8 байт).
/// Блок: 8 байт (как у DES).
///
/// Шифрование:   C = E_{K3}(D_{K2}(E_{K1}(P)))
/// Дешифрование: P = D_{K1}(E_{K2}(D_{K3}(C)))
///
/// Stateless (после SetKey): нет мутируемого состояния между вызовами.
/// </summary>
public sealed class TripleDesCipher : ISymmetricCipher
{
    public const int BlockSizeBytes = 8;
    public const int KeySizeBytes = 24;

    private readonly DesCipher _des = new();
    private byte[]? _k1;
    private byte[]? _k2;
    private byte[]? _k3;

    public void SetKey(byte[] key)
    {
        if (key is null) throw new ArgumentNullException(nameof(key));
        if (key.Length != KeySizeBytes)
            throw new ArgumentException(
                $"3DES key must be {KeySizeBytes} bytes, got {key.Length}.", nameof(key));

        _k1 = key[0..8];
        _k2 = key[8..16];
        _k3 = key[16..24];
    }

    public byte[] EncryptBlock(byte[] block)
    {
        EnsureKeySet();
        EnsureBlockSize(block);

        // C = E_{K3}(D_{K2}(E_{K1}(P)))
        _des.SetKey(_k1!);
        byte[] step1 = _des.EncryptBlock(block);

        _des.SetKey(_k2!);
        byte[] step2 = _des.DecryptBlock(step1);

        _des.SetKey(_k3!);
        return _des.EncryptBlock(step2);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        EnsureKeySet();
        EnsureBlockSize(block);

        // P = D_{K1}(E_{K2}(D_{K3}(C)))
        _des.SetKey(_k3!);
        byte[] step1 = _des.DecryptBlock(block);

        _des.SetKey(_k2!);
        byte[] step2 = _des.EncryptBlock(step1);

        _des.SetKey(_k1!);
        return _des.DecryptBlock(step2);
    }

    private void EnsureKeySet()
    {
        if (_k1 is null || _k2 is null || _k3 is null)
            throw new InvalidOperationException(
                "Key is not set. Call SetKey before EncryptBlock/DecryptBlock.");
    }

    private static void EnsureBlockSize(byte[] block)
    {
        if (block is null) throw new ArgumentNullException(nameof(block));
        if (block.Length != BlockSizeBytes)
            throw new ArgumentException(
                $"3DES block must be {BlockSizeBytes} bytes, got {block.Length}.",
                nameof(block));
    }
}