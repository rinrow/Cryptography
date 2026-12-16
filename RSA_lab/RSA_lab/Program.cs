using RSA_lab.RSA;
using RSA_lab.WienerAttack;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static void DemoRsa()
    {
        const int bitLength = 192;
        const double minProbability = 0.999;
        const string message = "Hello, RSA!, ватафак ебать";

        var rsa = new RsaService(
            RsaService.PrimalityTestType.MillerRabin,
            minProbability,
            bitLength);


        var keyPair = rsa.GenerateKeyPair();

        byte[] plaintext = Encoding.UTF8.GetBytes(message);

        byte[] ciphertext = rsa.Encrypt(plaintext, keyPair.Public);
        byte[] decrypted = rsa.Decrypt(ciphertext, keyPair.Private);

        Console.WriteLine("=== RSA: шифрование/дешифрование сообщения ===");
        Console.WriteLine($"bitLength = {bitLength}, probability = {minProbability}");
        Console.WriteLine($"Исходное сообщение: \"{message}\"");
        Console.WriteLine($"Открытый текст ({plaintext.Length} байт): {ToHex(plaintext)}");
        Console.WriteLine();
        Console.WriteLine($"Шифртекст ({ciphertext.Length} байт): {ToHex(ciphertext)}");
        Console.WriteLine();
        Console.WriteLine($"Расшифровано ({decrypted.Length} байт): {ToHex(decrypted)}");
        Console.WriteLine($"Расшифрованная строка: \"{Encoding.UTF8.GetString(decrypted)}\"");

    }


    static void DemoWinnerAttack()
    {
        Console.WriteLine("=== Атака Винера: генерация уязвимого ключа и его взлом ===");

        var gen = new VulnerableKeyGenerator(bitLength: 64);
        var pair = gen.Generate();

        Console.WriteLine($"p = {pair.P}");
        Console.WriteLine($"q = {pair.Q}");
        Console.WriteLine($"n = {pair.Public.N}");
        Console.WriteLine($"phi = {pair.Phi}");
        Console.WriteLine($"e = {pair.Public.E}");
        Console.WriteLine($"d = {pair.Private.D}  (бит: {pair.Private.D.GetBitLength()})");
        Console.WriteLine();

        var attack = new WienerAttackService();
        var result = attack.Attack(pair.Public);

        Console.WriteLine($"Атака: Success = {result.Success}");
        Console.WriteLine($"Найденное d:  {result.D}");
        Console.WriteLine($"Найденное phi:  {result.Phi}");
        Console.WriteLine($"Подходящих дробей: {result.Convergents.Count}");
        Console.WriteLine();

        Console.WriteLine("Подходящие дроби k/d для e/n:");
        foreach (var c in result.Convergents)
            Console.WriteLine($"  [{c.Index}] k = {c.K}, d = {c.D}");
    }

    static async Task DemoFileRsa()
    {
        const int bitLength = 256;
        const double minProbability = 0.999;

        string? aPath = "C:\\Users\\RinRow\\Desktop\\in.txt";
        string? bPath = "C:\\Users\\RinRow\\Desktop\\res";
        string? cPath = "C:\\Users\\RinRow\\Desktop\\out.txt";

        if (!File.Exists(aPath))
        {
            File.WriteAllText(
                aPath,
                "Тестовый файл для блочного RSA.\nHello, RSA file encryption!\n0123456789\n");
            Console.WriteLine($"Входной файл не найден — создан тестовый: {aPath}");
            Console.WriteLine();
        }

        var rsa = new RsaService(
            RsaService.PrimalityTestType.MillerRabin,
            minProbability,
            bitLength);

        var keyPair = rsa.GenerateKeyPair();
        var fileRsa = new RSAFileEncryption(rsa);

        int plainBlockSize = RSAFileEncryption.GetPlainBlockSize(keyPair.Public.N);
        int cipherBlockSize = RSAFileEncryption.GetCipherBlockSize(keyPair.Public.N);
        long inputLength = new FileInfo(aPath!).Length;

        Console.WriteLine("=== RSA: блочное шифрование/дешифрование файла ===");
        Console.WriteLine($"N = {keyPair.Public.N.GetBitLength()} бит, " +
                          $"открытый блок = {plainBlockSize} байт, " +
                          $"шифрованный блок = {cipherBlockSize} байт");
        Console.WriteLine($"Входной файл:  {aPath} ({inputLength} байт)");

        var stopwatch = Stopwatch.StartNew();
        await fileRsa.EncryptFileAsync(aPath!, bPath!, keyPair.Public);
        stopwatch.Stop();

        long encryptedLength = new FileInfo(bPath!).Length;
        Console.WriteLine($"Зашифровано:   {bPath} ({encryptedLength} байт), " +
                          $"время = {stopwatch.ElapsedMilliseconds} мс");

        stopwatch.Restart();
        await fileRsa.DecryptFileAsync(bPath!, cPath!, keyPair.Private);
        stopwatch.Stop();

        long outputLength = new FileInfo(cPath!).Length;
        Console.WriteLine($"Расшифровано:  {cPath} ({outputLength} байт), " +
                          $"время = {stopwatch.ElapsedMilliseconds} мс");

        bool filesEqual = FilesEqual(aPath!, cPath!);
        Console.WriteLine(filesEqual
            ? "Проверка: файлы совпадают — шифрование и дешифрование корректны."
            : "Проверка: ОШИБКА — расшифрованный файл отличается от исходного.");
    }

    private static bool FilesEqual(string firstPath, string secondPath)
    {
        var firstInfo = new FileInfo(firstPath);
        var secondInfo = new FileInfo(secondPath);
        if (firstInfo.Length != secondInfo.Length)
            return false;

        using var first = File.OpenRead(firstPath);
        using var second = File.OpenRead(secondPath);

        const int bufferSize = 81920;
        byte[] firstBuffer = new byte[bufferSize];
        byte[] secondBuffer = new byte[bufferSize];

        while (true)
        {
            int firstRead = first.Read(firstBuffer, 0, bufferSize);
            int secondRead = second.Read(secondBuffer, 0, bufferSize);

            if (firstRead != secondRead)
                return false;
            if (firstRead == 0)
                return true;

            if (!firstBuffer.AsSpan(0, firstRead).SequenceEqual(secondBuffer.AsSpan(0, secondRead)))
                return false;
        }
    }

    public static async Task Main(string[] args)
    {
        //DemoRsa();
        //DemoWinnerAttack();
        await DemoFileRsa();
    }

    private static string ToHex(byte[] data)
        => string.Join(' ', data.Select(b => b.ToString("X2")));
}
