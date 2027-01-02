using System.IO.Compression;
using System.Security.Cryptography;
using GanCrypt;

string root = Directory.CreateTempSubdirectory("GanCryptTests").FullName;
byte[] password = "Regression tests only"u8.ToArray();
try
{
    foreach (int version in new[] { 1, 2, 3 })
    {
        string fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", $"v{version}.bin");
        string restored = Path.Combine(root, "historical.txt");
        FileCipher.Read(fixture, "fixture-password"u8.ToArray(), null, _ => {}, default, name =>
        {
            if (name != (version == 1 ? "v1" : "sample.txt"))
                throw new Exception("Historical name mismatch.");
            return (restored, false);
        });
        if (!File.ReadAllBytes(restored).SequenceEqual("Historical GanCrypt sample\n"u8.ToArray()))
            throw new Exception("Historical content mismatch.");
        File.Delete(restored);
    }
    Console.WriteLine("Historical fixtures passed");
    if (RecoveryStream.EncodedLength(1) != 164000 || RecoveryStream.EncodedLength(131068) != 164000
        || RecoveryStream.EncodedLength(131069) != 328000)
        throw new Exception("Recovery stripe size mismatch.");
    var date = new DateTime(2012, 4, 5, 6, 7, 8, DateTimeKind.Utc);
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
            File.SetLastWriteTimeUtc(input, date);
            FileCipher.Encrypt([input], password, null, false, false, _ => {}, default,
                _ => (encrypted, false), aes);
            FileCipher.Read(encrypted, password, null, _ => {}, default, null);
            FileCipher.Read(encrypted, password, null, _ => {}, default, name =>
            {
                if (name != "sample.bin")
                    throw new Exception("Original filename lost.");
                return (output, false);
            });
            if (File.GetLastWriteTimeUtc(output) != date)
                throw new Exception("Timestamp mismatch.");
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
        File.SetLastWriteTimeUtc(Path.Combine(tree, "note.txt"), date);
        Directory.SetLastWriteTimeUtc(tree, date);
        FileCipher.Encrypt([tree], password, null, true, false, _ => {}, default, _ => (encrypted, false), aes);
        string restored = FileCipher.Read(encrypted, password, null, _ => {}, default,
            _ => (output, false), (name, zip) =>
            {
                using var archive = new ArchiveRestore(zip, default);
                return archive.Extract(folder, Path.GetFileNameWithoutExtension(name), default, _ => {});
            });
        if (Directory.GetLastWriteTimeUtc(restored) != date ||
            File.GetLastWriteTimeUtc(Path.Combine(restored, "note.txt")) != date)
            throw new Exception("Archive timestamp mismatch.");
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
