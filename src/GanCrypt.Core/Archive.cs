using System.IO;
using System.IO.Compression;

namespace GanCrypt;

internal static class Archive
{
    public static bool Required(string[] paths) => paths.Length > 1 || Directory.Exists(paths[0]);

    public static string Name(string[] paths) => paths.Length > 1 ? "Files.zip"
        : Path.GetFileName(paths[0]) + (Directory.Exists(paths[0]) ? ".zip" : "");

    internal static void CheckAesSize(string[] paths, bool separate, CancellationToken token)
    {
        long remaining = AesSegments.InputLimit;
        foreach (string path in paths)
        {
            if (separate)
                remaining = AesSegments.InputLimit;
            try
            {
                Check(path);
            }
            catch (Exception ex) when (separate && ex is not AesSizeException
                && ex is IOException or UnauthorizedAccessException)
            {
                // The batch reports inaccessible inputs individually during encryption.
            }
        }

        void Check(string path)
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The selection contains a link or a cloud placeholder.");
            if ((attributes & FileAttributes.Directory) != 0)
            {
                foreach (string item in Directory.EnumerateFileSystemEntries(path))
                    Check(item);
                return;
            }
            remaining -= new FileInfo(path).Length;
            if (remaining < 0)
                throw new AesSizeException();
        }
    }

    public static void Write(string[] paths, Stream destination, bool compress, CancellationToken token,
        bool aes = false)
    {
        using var zip = new ZipArchive(destination, ZipArchiveMode.Create, true);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long remaining = aes ? AesSegments.InputLimit : long.MaxValue;
        var level = compress ? CompressionLevel.Optimal : CompressionLevel.NoCompression;
        foreach (string path in paths)
            Add(path, Path.GetFileName(path));

        void Add(string path, string name)
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The selection contains a link or a cloud placeholder.");
            if (!names.Add(name))
                throw new IOException("The selection contains duplicate names.");
            if ((attributes & FileAttributes.Directory) != 0)
            {
                SetTime(zip.CreateEntry(name + "/"), Directory.GetLastWriteTimeUtc(path));
                foreach (string item in Directory.EnumerateFileSystemEntries(path))
                    Add(item, name + "/" + Path.GetFileName(item));
                return;
            }
            using var file = File.OpenRead(path);
            var record = zip.CreateEntry(name, level);
            SetTime(record, File.GetLastWriteTimeUtc(file.SafeFileHandle));
            using var entry = record.Open();
            remaining -= Copy(file, entry, token, remaining);
        }
    }

    private static void SetTime(ZipArchiveEntry entry, DateTime utc)
    {
        var local = new DateTimeOffset(utc).ToLocalTime();
        if (local.Year is >= 1980 and <= 2107)
            entry.LastWriteTime = local;
    }

    public static long Copy(Stream input, Stream output, CancellationToken token, long limit = long.MaxValue)
    {
        byte[] buffer = new byte[128 * 1024];
        try
        {
            int count;
            long total = 0;
            while ((count = input.Read(buffer)) != 0)
            {
                token.ThrowIfCancellationRequested();
                total += count;
                if (total > limit)
                    throw new AesSizeException();
                output.Write(buffer, 0, count);
            }
            return total;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
