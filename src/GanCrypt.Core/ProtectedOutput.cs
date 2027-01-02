using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace GanCrypt;

// Keep the kernel's delete-on-close protection until the complete file is flushed.
// A filesystem without this capability must fail before any plaintext is written.
internal sealed class ProtectedOutput : IDisposable
{
    private readonly string temporary;
    private readonly SafeFileHandle handle;
    private bool published;
    internal FileStream Stream { get; }

    public ProtectedOutput(string target)
    {
        temporary = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(target))!, ".gancrypt-pending-" + Path.GetRandomFileName());
        handle = CreateFile(temporary, 0xC0010000, 0, IntPtr.Zero, 1, 0x04000100, IntPtr.Zero);
        if (handle.IsInvalid)
            throw new Win32Exception();
        try
        {
            SetDeleteOnClose(true);
            Stream = new FileStream(handle, FileAccess.ReadWrite);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public void Publish(string target, bool replace, DateTime? modified = null)
    {
        Stream.Flush(true);
        if (modified.HasValue)
            File.SetLastWriteTimeUtc(handle, modified.Value);
        // Keep delete-on-close through the rename for new files. For replacement,
        // disarm only after flushing so a crash cannot delete the previous destination.
        if (replace)
            SetDeleteOnClose(false);
        Rename(target, replace);
        published = true;
        if (!replace)
            SetDeleteOnClose(false);
    }

    private void Rename(string target, bool replace)
    {
        // FILE_RENAME_INFO contains a pointer-sized RootDirectory and an inline UTF-16 name.
        byte[] name = System.Text.Encoding.Unicode.GetBytes(Path.GetFullPath(target));
        int offset = 2 * IntPtr.Size + sizeof(int);
        byte[] info = new byte[offset + name.Length + sizeof(char)];
        info[0] = replace ? (byte)1 : (byte)0;
        BitConverter.TryWriteBytes(info.AsSpan(offset - sizeof(int)), name.Length);
        name.CopyTo(info, offset);
        if (!RenameFile(handle, 3, info, (uint)info.Length))
        {
            int error = Marshal.GetLastWin32Error();
            if (error is 80 or 183)
                throw new IOException("The destination already exists.");
            throw new Win32Exception(error);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    private static extern bool RenameFile(SafeFileHandle file, int infoClass, byte[] info, uint size);

    public void Dispose()
    {
        Stream.Dispose();
        if (!published && File.Exists(temporary))
            File.Delete(temporary);
    }

    private void SetDeleteOnClose(bool delete)
    {
        // FileDispositionInfoEx, FILE_DISPOSITION_FLAG_ON_CLOSE | optional DELETE.
        uint flags = delete ? 9u : 8u;
        if (!SetFileInformationByHandle(handle, 21, ref flags, sizeof(uint)))
            throw new Win32Exception();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass,
        ref uint flags, uint size);
}
