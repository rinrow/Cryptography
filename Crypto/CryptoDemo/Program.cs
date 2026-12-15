using Crypto.Core.Context;
using Crypto.Core.Enums;
using Crypto.Core.Interfaces;
using Crypto.DEAL;
using Crypto.DES;
using Crypto.TripleDES;
using Crypto.Rijndael;
using Rijndael.Core;
using Rijndael.Gf256.Implementations;
using System;

namespace CryptoDemo;

class Program
{
    static void Main()
    {
        InteractiveDemo.Run();
    }
}

public static class InteractiveDemo
{
    private static readonly byte[] Key =
        { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };

    private static readonly byte[] IV = new byte[8];

    public static void Run()
    {

        string? aPath = "C:\\Users\\RinRow\\Desktop\\in.txt";

        string? bPath = "C:\\Users\\RinRow\\Desktop\\res";

        string? cPath = "C:\\Users\\RinRow\\Desktop\\out.txt";

        CipherMode mode;
        PaddingMode padding;
        ISymmetricCipher cipher;
        try
        {
            mode = AskMode();
            padding = AskPadding();
            cipher = AskCipher();
        }
        catch (ArgumentException ex)
        {
            Console.WriteLine($"Ошибка: {ex.Message}");
            return;
        }

        int blockSize = cipher switch
        {
            DesCipher => DesCipher.BlockSizeBytes,
            DealCipher => DealCipher.BlockSizeBytes,
            TripleDesCipher => TripleDesCipher.BlockSizeBytes,
            RijndaelCipher rijndael => rijndael.BlockSizeBytes,
            _ => throw new NotSupportedException()
        };

        int keySize = cipher switch
        {
            DesCipher => DesCipher.KeySizeBytes,
            DealCipher => DealCipher.KeySizeBytes,
            TripleDesCipher => TripleDesCipher.KeySizeBytes,
            RijndaelCipher rijndael => rijndael.KeySizeBytes,
            _ => throw new NotSupportedException()
        };

        byte[] iv = new byte[blockSize];
        byte[] key = new byte[keySize];

        cipher.SetKey(key);

        var ctx = new SymmetricCipherContext(
            cipher, mode, padding, mode == CipherMode.ECB ? null : iv);

        try
        {
            // 1. Шифруем A → B
            Console.WriteLine();
            Console.WriteLine($"[1/2] Шифрование: {aPath} → {bPath}");
            ctx.EncryptFileAsync(aPath, bPath).GetAwaiter().GetResult();
            Console.WriteLine($"      Готово. Размер: {new FileInfo(bPath).Length} байт");

            // 2. Дешифруем B → C
            Console.WriteLine($"[2/2] Дешифрование: {bPath} → {cPath}");
            ctx.DecryptFileAsync(bPath, cPath).GetAwaiter().GetResult();
            Console.WriteLine($"      Готово. Размер: {new FileInfo(cPath).Length} байт");

        }
        catch (Exception ex)
        {
            Console.WriteLine($"Ошибка: {ex.Message}");
        }
    }

    private static ISymmetricCipher AskCipher()
    {
        Console.WriteLine();
        Console.WriteLine("Алгоритм:");
        Console.WriteLine("1. DES");
        Console.WriteLine("2. DEAL");
        Console.WriteLine("3. 3DES");
        Console.WriteLine("4. Rijndael");
        Console.Write("Выбор: ");

        return Console.ReadLine() switch
        {
            "1" => new DesCipher(),
            "2" => new DealCipher(),
            "3" => new TripleDesCipher(),
            "4" => AskRijndael(),
            _ => throw new ArgumentException("Неверный алгоритм")
        };
    }

    private static RijndaelCipher AskRijndael()
    {
        int blockSizeBits = AskRijndaelSize("Размер блока");
        int keySizeBits = AskRijndaelSize("Размер ключа");
        byte modulus = AskRijndaelModulus();

        Console.WriteLine();
        Console.WriteLine(
            $"Rijndael: блок {blockSizeBits} бит, ключ {keySizeBits} бит, "
            + $"модуль GF(2^8) = 0x{modulus:X2} "
            + $"({new BinaryPolynomial(0x100u | modulus)})");

        return new RijndaelCipher(blockSizeBits, keySizeBits, modulus);
    }

    private static int AskRijndaelSize(string title)
    {
        Console.WriteLine();
        Console.WriteLine($"{title} (бит):");
        Console.WriteLine("1. 128");
        Console.WriteLine("2. 192");
        Console.WriteLine("3. 256");
        Console.Write("Выбор: ");

        return Console.ReadLine() switch
        {
            "1" => 128,
            "2" => 192,
            "3" => 256,
            _ => throw new ArgumentException($"Неверный {title.ToLowerInvariant()}")
        };
    }

    private static byte AskRijndaelModulus()
    {
        IReadOnlyList<byte> polynomials = new Gf256Service().GetIrreduciblePolynomials();

        Console.WriteLine();
        Console.WriteLine("Неприводимый над GF(2) полином степени 8:");

        for (int i = 0; i < polynomials.Count; i++)
        {
            byte modulus = polynomials[i];
            string polynomial = new BinaryPolynomial(0x100u | modulus).ToString();
            string mark = modulus == RijndaelCipher.DefaultModulus ? "  (AES)" : string.Empty;

            Console.WriteLine($"{i + 1,2}. 0x{modulus:X2}  {polynomial}{mark}");
        }

        Console.Write("Выбор: ");

        if (!int.TryParse(Console.ReadLine(), out int choice)
            || choice < 1
            || choice > polynomials.Count)
        {
            throw new ArgumentException("Неверный неприводимый полином");
        }

        return polynomials[choice - 1];
    }

    private static CipherMode AskMode()
    {
        Console.WriteLine();
        Console.WriteLine("Режим:");
        Console.WriteLine("1. ECB");
        Console.WriteLine("2. CBC");
        Console.WriteLine("3. PCBC");
        Console.WriteLine("4. CFB");
        Console.WriteLine("5. OFB");
        Console.WriteLine("6. CTR");
        Console.WriteLine("7. RandomDelta");
        Console.Write("Выбор: ");

        return Console.ReadLine() switch
        {
            "1" => CipherMode.ECB,
            "2" => CipherMode.CBC,
            "3" => CipherMode.PCBC,
            "4" => CipherMode.CFB,
            "5" => CipherMode.OFB,
            "6" => CipherMode.CTR,
            "7" => CipherMode.RandomDelta,
            _ => throw new ArgumentException("Неверный режим")
        };
    }

    private static PaddingMode AskPadding()
    {
        Console.WriteLine();
        Console.WriteLine("Набивка:");
        Console.WriteLine("1. Zeros");
        Console.WriteLine("2. ANSI X.923");
        Console.WriteLine("3. PKCS7");
        Console.WriteLine("4. ISO 10126");
        Console.Write("Выбор: ");

        return Console.ReadLine() switch
        {
            "1" => PaddingMode.Zeros,
            "2" => PaddingMode.AnsiX923,
            "3" => PaddingMode.Pkcs7,
            "4" => PaddingMode.Iso10126,
            _ => throw new ArgumentException("Неверная набивка")
        };
    }
}