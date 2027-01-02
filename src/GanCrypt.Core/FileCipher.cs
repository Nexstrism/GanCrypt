using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using LibSodium;

namespace GanCrypt;

internal sealed class UnrecognizedFileException() : IOException(
    "This file is not a recognized GanCrypt file. Select an encrypted file and try again.");

public static class FileCipher
{
    private static ReadOnlySpan<byte> Signature => "GANCRYPT"u8;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private const int MetadataSize = 776;
    private const byte KeyFile = 1, Compressed = 2, Recovery = 4;

    public static void Process(string source, string destination, byte[] password, bool decrypt,
        Action<int> report, CancellationToken token)
    {
        if (decrypt)
            Read(source, password, null, report, token, _ => (destination, false));
        else
            Encrypt([source], password, null, false, false, report, token, _ => (destination, false));
    }

    internal static string Encrypt(string[] paths, byte[] password, string? keyFile, bool compress,
        bool recovery, Action<int> report, CancellationToken token, Func<string, (string Path, bool Replace)> choose,
        bool aes = false)
    {
        ArgumentOutOfRangeException.ThrowIfZero(password.Length);
        if (aes)
            Archive.CheckAesSize(paths, false, token);
        bool archive = Archive.Required(paths);
        string name = Archive.Name(paths);
        ValidateName(name);
        var (target, replace) = choose(name + ".gancrypt");
        if (paths.Any(p => Path.GetFullPath(p).Equals(Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase)
            || (Directory.Exists(p) && Path.GetFullPath(target).StartsWith(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)) + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase))))
            throw new IOException("Save outside the selected files and folders.");

        byte flags = (byte)((keyFile == null ? 0 : KeyFile) | (compress && !archive ? Compressed : 0)
            | (recovery ? Recovery : 0));
        byte[] header = new byte[26 + (aes ? AesSegments.HeaderSize : CryptoSecretStream.HeaderLen)];
        Signature.CopyTo(header);
        header[8] = aes ? (byte)3 : (byte)2;
        header[9] = flags;
        RandomNumberGenerator.Fill(header.AsSpan(10, 16));
        var key = new byte[CryptoSecretStream.KeyLen];
        var state = new byte[CryptoSecretStream.StateLen];
        var metadata = new byte[MetadataSize];
        try
        {
            Derive(key, password, keyFile, header.AsSpan(10, 16), token);
            if (aes)
                AesSegments.Initialize(header.AsSpan(26));
            else
                CryptoSecretStream.InitializeEncryption(state, header.AsSpan(26), key);
            using var output = new ProtectedOutput(target);
            using var parity = recovery ? new RecoveryStream(output.Stream, true) : null;
            Stream file = parity ?? (Stream)output.Stream;
            file.Write(header);
            using var input = archive ? null : File.OpenRead(paths[0]);
            BinaryPrimitives.WriteInt64LittleEndian(metadata, input?.Length ?? -1);
            int nameLength = Utf8.GetBytes(name, metadata.AsSpan(8));
            // Older readers stop at the terminator. Zero padding means no saved time.
            int timeOffset = 9 + nameLength;
            if (input != null && timeOffset <= MetadataSize - sizeof(long))
                BinaryPrimitives.WriteInt64LittleEndian(metadata.AsSpan(timeOffset),
                    File.GetLastWriteTimeUtc(input.SafeFileHandle).Ticks);
            if (aes && input?.Length > AesSegments.InputLimit)
                throw new AesSizeException();
            if (!aes)
            {
                var encrypted = new byte[MetadataSize + CryptoSecretStream.OverheadLen];
                file.Write(CryptoSecretStream.EncryptChunk(state, encrypted, metadata, CryptoSecretStreamTag.Message, header));
            }
            using var stream = new CipherStream(file, state, header, key, true, token, () =>
            {
                if (input != null && input.Length > 0)
                    report((int)(100.0 * input.Position / input.Length));
            });
            if (aes)
                stream.Write(metadata);
            long limit = aes ? AesSegments.InputLimit : long.MaxValue;
            if (archive)
                Archive.Write(paths, stream, compress, token, aes);
            else if (compress)
            {
                using var gzip = new GZipStream(stream, CompressionLevel.Optimal, true);
                Archive.Copy(input!, gzip, token, limit);
            }
            else
                Archive.Copy(input!, stream, token, limit);
            stream.Finish();
            parity?.Complete();
            token.ThrowIfCancellationRequested();
            output.Publish(target, replace);
            return target;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(metadata);
        }
    }

    internal static string Read(string path, byte[] password, string? keyFile, Action<int> report,
        CancellationToken token, Func<string, (string Path, bool Replace)>? choose,
        Func<string, Stream, string>? restoreArchive = null)
    {
        ArgumentOutOfRangeException.ThrowIfZero(password.Length);
        using var input = File.OpenRead(path);
        Span<byte> marker = stackalloc byte[8];
        if (input.ReadAtLeast(marker, marker.Length, false) != marker.Length)
            throw new UnrecognizedFileException();
        bool recovery = !marker.SequenceEqual(Signature);
        bool recognized = !recovery;
        if (recovery)
        {
            input.Position = RecoveryStream.SignatureOffset;
            recognized = input.ReadAtLeast(marker, marker.Length, false) == marker.Length
                && marker.SequenceEqual(Signature);
            if (!recognized && input.Length < RecoveryStream.StripeSize)
                throw new UnrecognizedFileException();
        }
        input.Position = 0;
        using var parity = recovery ? new RecoveryStream(input, false) : null;
        Stream file = parity ?? (Stream)input;
        byte[] prefix = new byte[9];
        try
        {
            file.ReadExactly(prefix);
        }
        catch (InvalidDataException) when (!recognized)
        {
            throw new UnrecognizedFileException();
        }
        if (!prefix.AsSpan(0, 8).SequenceEqual(Signature))
            throw new UnrecognizedFileException();
        if (prefix[8] is not (1 or 2 or 3))
            throw new IOException("This GanCrypt file uses an unsupported format version.");
        DateTime? modified = null;
        bool legacy = prefix[8] == 1;
        bool aes = prefix[8] == 3;
        int saltOffset = legacy ? 9 : 10;
        byte[] header = new byte[saltOffset + 16 + (aes ? AesSegments.HeaderSize : CryptoSecretStream.HeaderLen)];
        prefix.CopyTo(header, 0);
        file.ReadExactly(header.AsSpan(9));
        byte flags = legacy ? (byte)0 : header[9];
        if ((flags & ~7) != 0 || recovery != ((flags & Recovery) != 0))
            throw new InvalidDataException();
        if ((flags & KeyFile) != 0 && keyFile == null)
            throw new IOException("This file requires a keyfile. Select the original keyfile.");
        if ((flags & KeyFile) == 0 && keyFile != null)
            throw new IOException("This file does not use a keyfile. Clear the selection.");

        var key = new byte[CryptoSecretStream.KeyLen];
        var state = new byte[CryptoSecretStream.StateLen];
        var metadata = new byte[MetadataSize];
        try
        {
            Derive(key, password, keyFile, header.AsSpan(saltOffset, 16), token);

            string name = ReadPass(file, null);
            if (choose == null && legacy)
                return "Verified. This older format does not authenticate the filename.";
            if (choose == null)
                return parity?.Repaired == true ? "Verified. Damaged blocks were recovered in memory."
                    : "Verified. The entire file passed authentication.";

            // Only GanCrypt archives have a negative length in authenticated v2 metadata.
            bool archive = !legacy && BinaryPrimitives.ReadInt64LittleEndian(metadata) == -1
                && restoreArchive != null;
            var (target, replace) = archive ? (Path.Combine(Path.GetTempPath(), name), false) : choose(name);
            token.ThrowIfCancellationRequested();
            if (Path.GetFullPath(path).Equals(Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Choose a different name from the source file.");
            input.Position = 0;
            using var second = recovery ? new RecoveryStream(input, false) : null;
            Stream replay = second ?? (Stream)input;
            var nextHeader = new byte[header.Length];
            replay.ReadExactly(nextHeader);
            if (!nextHeader.AsSpan().SequenceEqual(header))
                throw new InvalidDataException();
            using var output = new ProtectedOutput(target);
            if (ReadPass(replay, output.Stream) != name)
                throw new InvalidDataException();
            token.ThrowIfCancellationRequested();
            if (archive)
            {
                output.Stream.Position = 0;
                return restoreArchive!(name, output.Stream);
            }
            output.Publish(target, replace, modified);
            return target;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(metadata);
        }

        string ReadPass(Stream bytes, Stream? output)
        {
            if (!aes)
                CryptoSecretStream.InitializeDecryption(state, header.AsSpan(saltOffset + 16), key);
            int range = choose == null ? 100 : 50;
            using var stream = new CipherStream(bytes, state, header, key, false, token, () =>
                report((output == null ? 0 : 50) + (int)(range * (double)input.Position / input.Length)));
            string name = Path.GetFileNameWithoutExtension(path);
            long expected = -1;
            if (!legacy)
            {
                if (aes)
                    stream.ReadExactly(metadata);
                else
                {
                    var encrypted = new byte[MetadataSize + CryptoSecretStream.OverheadLen];
                    bytes.ReadExactly(encrypted);
                    CryptoSecretStream.DecryptChunk(state, metadata, out var tag, encrypted, header);
                    if (tag != CryptoSecretStreamTag.Message)
                        throw new InvalidDataException();
                }
                expected = BinaryPrimitives.ReadInt64LittleEndian(metadata);
                if (aes && expected > AesSegments.InputLimit)
                    throw new AesSizeException();
                int end = Array.IndexOf(metadata, (byte)0, 8);
                if (end < 0 || expected < -1)
                    throw new InvalidDataException();
                name = Utf8.GetString(metadata, 8, end - 8);
                if (expected >= 0 && end + 1 <= MetadataSize - sizeof(long))
                {
                    long ticks = BinaryPrimitives.ReadInt64LittleEndian(metadata.AsSpan(end + 1));
                    if (ticks > DateTime.MaxValue.Ticks || ticks < 0)
                        throw new InvalidDataException("Invalid file timestamp.");
                    if (ticks != 0)
                        modified = new DateTime(ticks, DateTimeKind.Utc);
                }
                ValidateName(name);
            }
            else
            {
                ValidateName(name);
            }

            using var gzip = (flags & Compressed) == 0 ? null : new GZipStream(stream, CompressionMode.Decompress, true);
            Stream payload = gzip ?? (Stream)stream;
            var buffer = new byte[128 * 1024];
            long total = 0;
            try
            {
                int n;
                while ((n = payload.Read(buffer)) > 0)
                {
                    token.ThrowIfCancellationRequested();
                    total += n;
                    if (expected >= 0 && total > expected)
                        throw new InvalidDataException();
                    output?.Write(buffer, 0, n);
                }
                if ((expected >= 0 && total != expected) || stream.ReadByte() != -1)
                    throw new InvalidDataException();
                return name;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }
    }

    private static void Derive(byte[] key, byte[] password, string? keyFile, ReadOnlySpan<byte> salt,
        CancellationToken token)
    {
        byte[]? combined = null;
        try
        {
            if (keyFile != null)
            {
                using var file = File.OpenRead(keyFile);
                if (file.Length == 0)
                    throw new IOException("Select a nonempty keyfile.");
                var digest = SHA256.HashData(file);
                try { combined = HMACSHA256.HashData(digest, password); }
                finally { CryptographicOperations.ZeroMemory(digest); }
            }
            token.ThrowIfCancellationRequested();
            CryptoPasswordHashArgon.DeriveKey(key, combined ?? password, salt,
                3, 128 * 1024 * 1024, PasswordHashArgonAlgorithm.Argon2id13);
            token.ThrowIfCancellationRequested();
        }
        finally
        {
            if (combined != null)
                CryptographicOperations.ZeroMemory(combined);
        }
    }

    internal static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 255 || name.EndsWith(' ') || name.EndsWith('.')
            || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || Regex.IsMatch(name.Split('.')[0].TrimEnd(), @"^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$)$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            throw new InvalidDataException("Unsafe filename.");
    }
}
