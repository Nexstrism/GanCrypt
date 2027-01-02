using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;

namespace GanCrypt;

internal sealed class ArchiveRestore : IDisposable
{
    private readonly ZipArchive zip;
    private readonly List<(ZipArchiveEntry Entry, string Path, bool Folder)> entries = [];
    public long Bytes { get; private set; }
    public int Count => entries.Count;
    public IEnumerable<string> Preview => entries.Take(200).Select(item => item.Entry.FullName);

    public ArchiveRestore(Stream verifiedZip, CancellationToken token)
    {
        zip = new ZipArchive(verifiedZip, ZipArchiveMode.Read, true);
        try
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in zip.Entries)
            {
                token.ThrowIfCancellationRequested();
                bool folder = entry.FullName.EndsWith('/');
                string path = folder ? entry.FullName[..^1] : entry.FullName;
                foreach (string part in path.Split('/'))
                    FileCipher.ValidateName(part);
                if (!names.Add(path) || (entry.ExternalAttributes & 0xF0000000) == 0xA0000000
                    || (entry.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0
                    || (folder && entry.Length != 0))
                    throw new InvalidDataException("Unsafe or duplicate archive entry.");
                if (!folder)
                    files.Add(path);
                Bytes = checked(Bytes + entry.Length);
                entries.Add((entry, path, folder));
            }
            foreach (var item in entries)
            {
                int index = item.Path.IndexOf('/');
                while (index >= 0)
                {
                    if (files.Contains(item.Path[..index]))
                        throw new InvalidDataException("Conflicting archive paths.");
                    index = item.Path.IndexOf('/', index + 1);
                }
            }
        }
        catch
        {
            zip.Dispose();
            throw;
        }
    }

    public string Extract(string parent, string name, CancellationToken token, Action<int> report)
    {
        FileCipher.ValidateName(name);
        var root = new DirectoryInfo(parent);
        for (var part = root; part != null; part = part.Parent)
            if ((part.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Choose a destination without links or junctions.");

        // A single folder already has an explicit root entry in GanCrypt archives.
        string? top = entries.Count > 0 && entries[0].Folder ? entries[0].Path : null;
        if (top != null && (top.Contains('/') || entries.Skip(1).Any(e =>
            !e.Path.StartsWith(top + "/", StringComparison.Ordinal))))
            top = null;
        name = top ?? name;
        string target = Path.Combine(root.FullName, name);
        for (int i = 2; Directory.Exists(target) || File.Exists(target); i++)
            target = Path.Combine(root.FullName, $"{name} ({i})");

        // Publish only a complete, verified directory. Never merge into an existing tree.
        string staging = Path.Combine(root.FullName, ".gancrypt-extract-" + Path.GetRandomFileName());
        if (Directory.Exists(staging) || File.Exists(staging))
            throw new IOException("Could not reserve the extraction folder.");
        Directory.CreateDirectory(staging);
        bool complete = false;
        try
        {
            int done = 0;
            foreach (var (entry, path, folder) in entries)
            {
                token.ThrowIfCancellationRequested();
                if (path == top)
                {
                    report(++done * 100 / Count);
                    continue;
                }
                string relative = top == null ? path : path[(top.Length + 1)..];
                string output = Path.GetFullPath(Path.Combine(staging, relative));
                if (!output.StartsWith(staging + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Unsafe archive path.");
                if (folder)
                    Directory.CreateDirectory(output);
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(output)!);
                    RestoreFile(entry, output, token);
                }
                report(++done * 100 / Count);
            }
            token.ThrowIfCancellationRequested();
            // Apply directory times after creating their children.
            foreach (var item in entries.Where(e => e.Folder).OrderByDescending(e => e.Path.Length))
            {
                string relative = item.Path == top ? "" : top == null ? item.Path : item.Path[(top.Length + 1)..];
                Directory.SetLastWriteTimeUtc(Path.Combine(staging, relative), item.Entry.LastWriteTime.UtcDateTime);
            }
            Directory.Move(staging, target);
            complete = true;
            return target;
        }
        finally
        {
            if (!complete)
                Directory.Delete(staging, true);
        }
    }

    private static void RestoreFile(ZipArchiveEntry entry, string path, CancellationToken token)
    {
        using var input = entry.Open();
        using var pending = new ProtectedOutput(path);
        var output = pending.Stream;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[128 * 1024];
        try
        {
            int count;
            while ((count = input.Read(buffer)) > 0)
            {
                token.ThrowIfCancellationRequested();
                if (count > entry.Length - output.Position)
                    throw new InvalidDataException("Unexpected archive entry length.");
                output.Write(buffer, 0, count);
                hash.AppendData(buffer, 0, count);
            }
            output.Flush(true);
            if (output.Length != entry.Length)
                throw new InvalidDataException("Incomplete archive entry.");
            output.Position = 0;
            if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), SHA256.HashData(output)))
                throw new IOException("Restored file failed verification.");
            pending.Publish(path, false, entry.LastWriteTime.UtcDateTime);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public void Dispose() => zip.Dispose();
}
