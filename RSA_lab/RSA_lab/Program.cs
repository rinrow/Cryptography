using RSA_lab.RSA;
using RSA_lab.WienerAttack;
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

    public static void Main(string[] args)
    {
        //DemoRsa();
        DemoWinnerAttack();
    }

    private static string ToHex(byte[] data)
        => string.Join(' ', data.Select(b => b.ToString("X2")));
}
