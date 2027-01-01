using System.IO;
using System.Security.Cryptography;
using LibSodium;

namespace GanCrypt;

internal sealed class CipherStream(Stream file, byte[] state, byte[] header, byte[] key, bool writing,
    CancellationToken token, Action progress) : Stream
{
    private const int Block = 1024 * 1024;
    private readonly AesSegments? aes = header[8] == 3 ? new AesSegments(key, header) : null;
    private readonly byte[] plain = new byte[Block];
    private readonly byte[] cipher = new byte[Block + CryptoSecretStream.OverheadLen];
    private int position, count;
    private bool final;
    private long processed;
    private int pending = -1;
    private int Capacity => aes == null ? Block
        : Block - AesSegments.TagSize - (processed == 0 ? AesSegments.HeaderSize : 0);

    public override bool CanRead => !writing;
    public override bool CanWrite => writing;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() => file.Flush();

    public override void Write(byte[] data, int offset, int length) => Write(data.AsSpan(offset, length));
    public override void Write(ReadOnlySpan<byte> data)
    {
        if (!writing || final)
            throw new InvalidOperationException();
        while (!data.IsEmpty)
        {
            token.ThrowIfCancellationRequested();
            // AES needs to know if a full segment is also the last one.
            if (count == Capacity)
                WriteBlock(false);
            int n = Math.Min(data.Length, Capacity - count);
            data[..n].CopyTo(plain.AsSpan(count));
            count += n;
            data = data[n..];
            if (aes == null && count == Block)
                WriteBlock(false);
        }
    }

    private void WriteBlock(bool last)
    {
        if (aes == null)
        {
            var tag = last ? CryptoSecretStreamTag.Final : CryptoSecretStreamTag.Message;
            file.Write(CryptoSecretStream.EncryptChunk(state, cipher, plain.AsSpan(0, count), tag, header));
        }
        else
        {
            CheckSize(count);
            var segment = cipher.AsSpan(0, count + AesSegments.TagSize);
            aes.Transform(plain.AsSpan(0, count), segment, true, last);
            file.Write(segment);
        }
        count = 0;
        final = last;
        progress();
    }

    public void Finish()
    {
        if (!writing || final)
            throw new InvalidOperationException();
        token.ThrowIfCancellationRequested();
        WriteBlock(true);
    }

    public override int Read(byte[] data, int offset, int length) => Read(data.AsSpan(offset, length));
    public override int Read(Span<byte> data)
    {
        if (data.IsEmpty)
            return 0;
        if (position == count)
        {
            if (final)
                return 0;
            token.ThrowIfCancellationRequested();
            if (aes == null)
                ReadSecretStream();
            else
                ReadAes();
            position = 0;
            progress();
        }

        int n = Math.Min(data.Length, count - position);
        plain.AsSpan(position, n).CopyTo(data);
        position += n;
        return n;
    }

    private void ReadSecretStream()
    {
        int size = file.ReadAtLeast(cipher, cipher.Length, false);
        if (size < CryptoSecretStream.OverheadLen)
            throw new InvalidDataException();
        count = CryptoSecretStream.DecryptChunk(state, plain, out var tag,
            cipher.AsSpan(0, size), header).Length;
        final = size != cipher.Length;
        if (tag != (final ? CryptoSecretStreamTag.Final : CryptoSecretStreamTag.Message))
            throw new InvalidDataException();
    }

    private void ReadAes()
    {
        int capacity = Capacity + AesSegments.TagSize;
        int offset = pending < 0 ? 0 : 1;
        if (offset != 0)
            cipher[0] = (byte)pending;
        int size = offset + file.ReadAtLeast(cipher.AsSpan(offset, capacity - offset), capacity - offset, false);
        if (size <= AesSegments.TagSize)
            throw new InvalidDataException("Incomplete AES segment.");
        pending = size == capacity ? file.ReadByte() : -1;
        final = pending < 0;
        count = size - AesSegments.TagSize;
        CheckSize(count);
        aes!.Transform(cipher.AsSpan(0, size), plain.AsSpan(0, count), false, final);
    }

    private void CheckSize(int size)
    {
        processed += size;
        if (processed > AesSegments.PayloadLimit)
            throw new AesSizeException();
    }

    protected override void Dispose(bool disposing)
    {
        aes?.Dispose();
        CryptographicOperations.ZeroMemory(plain);
        base.Dispose(disposing);
    }
}
