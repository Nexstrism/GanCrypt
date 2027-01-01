using System.IO.Compression;
using System.Security.Cryptography;
using GanCrypt;

string root = Directory.CreateTempSubdirectory("GanCryptTests").FullName;
byte[] password = "Regression tests only"u8.ToArray();
try
{
    foreach (bool aes in new[] { false, true })
    {
        string folder = Directory.CreateDirectory(Path.Combine(root, aes ? "AES" : "ChaCha")).FullName;
        string input = Path.Combine(folder, "sample.bin");
        string encrypted = Path.Combine(folder, "renamed.gancrypt");
        string output = Path.Combine(folder, "restored.bin");
        string keyfile = Path.Combine(folder, "test.key");
        File.WriteAllBytes(keyfile, RandomNumberGenerator.GetBytes(32));
        foreach (int length in new[] { 0, 1, 1047744, 1048576, 2097171 })
        {
            byte[] data = RandomNumberGenerator.GetBytes(length);
            File.WriteAllBytes(input, data);
            FileCipher.Encrypt([input], password, null, false, false, _ => {}, default,
                _ => (encrypted, false), aes);
            FileCipher.Read(encrypted, password, null, _ => {}, default, null);
            FileCipher.Read(encrypted, password, null, _ => {}, default, name =>
            {
                if (name != "sample.bin")
                    throw new Exception("Original filename lost.");
                return (output, false);
            });
            if (!data.SequenceEqual(File.ReadAllBytes(output)))
                throw new Exception("Round trip failed.");
            File.Delete(output);
            File.Delete(encrypted);
        }

        FileCipher.Encrypt([input], password, keyfile, true, true, _ => {}, default,
            _ => (encrypted, false), aes);
        byte[] damaged = File.ReadAllBytes(encrypted);
        damaged[40] ^= 1;
        File.WriteAllBytes(encrypted, damaged);
        FileCipher.Read(encrypted, password, keyfile, _ => {}, default, _ => (output, false));
        if (!File.ReadAllBytes(input).SequenceEqual(File.ReadAllBytes(output)))
            throw new Exception("Recovery failed.");
        File.Delete(output);
        Reject(() => FileCipher.Read(encrypted, "wrong"u8.ToArray(), keyfile, _ => {}, default, _ => (output, false)));
        Reject(() => FileCipher.Read(encrypted, password, null, _ => {}, default, _ => (output, false)));
        File.WriteAllBytes(encrypted, damaged[..^1]);
        Reject(() => FileCipher.Read(encrypted, password, keyfile, _ => {}, default, _ => (output, false)));
        if (File.Exists(output))
            throw new Exception("Invalid output published.");
        File.Delete(encrypted);

        string tree = Directory.CreateDirectory(Path.Combine(folder, "notes")).FullName;
        Directory.CreateDirectory(Path.Combine(tree, "empty"));
        File.WriteAllText(Path.Combine(tree, "note.txt"), "Hello");
        FileCipher.Encrypt([tree], password, null, true, false, _ => {}, default, _ => (encrypted, false), aes);
        string restored = FileCipher.Read(encrypted, password, null, _ => {}, default,
            _ => (output, false), (name, zip) =>
            {
                using var archive = new ArchiveRestore(zip, default);
                return archive.Extract(folder, Path.GetFileNameWithoutExtension(name), default, _ => {});
            });
        if (!Directory.Exists(Path.Combine(restored, "empty")) ||
            File.ReadAllText(Path.Combine(restored, "note.txt")) != "Hello")
            throw new Exception("Folder restoration failed.");
        Console.WriteLine(aes ? "AES-256-GCM passed" : "XChaCha20-Poly1305 passed");
    }

    using var unsafeZip = new MemoryStream();
    using (var zip = new ZipArchive(unsafeZip, ZipArchiveMode.Create, true))
        zip.CreateEntry("../escape");
    unsafeZip.Position = 0;
    Reject(() => new ArchiveRestore(unsafeZip, default));
    Console.WriteLine("Unsafe archive paths rejected");
}
finally
{
    CryptographicOperations.ZeroMemory(password);
    Directory.Delete(root, true);
}

static void Reject(Action action)
{
    try { action(); }
    catch (Exception ex) when (ex is IOException or InvalidDataException or CryptographicException
        or LibSodium.LibSodiumException)
    {
        return;
    }
    throw new Exception("Invalid input accepted.");
}
