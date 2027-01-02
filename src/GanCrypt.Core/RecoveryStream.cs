using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using Witteborn.ReedSolomon;

namespace GanCrypt;

// Each stripe protects the encrypted bytes, including the salt and stream header.
// Checksums identify damaged shards. SecretStream remains the authority on authenticity.
internal sealed class RecoveryStream(Stream file, bool writing) : Stream
{
    private const int Data = 8, Parity = 2, Size = 16384, Capacity = Data * Size - 4;
    // The first shard begins with its checksum and the stripe's payload length.
    internal const int SignatureOffset = 16 + sizeof(int);
    internal const int StripeSize = (Data + Parity) * (Size + 16);
    internal static long EncodedLength(long bytes) =>
        checked((bytes / Capacity + (bytes % Capacity == 0 ? 0 : 1)) * StripeSize);

    private readonly ReedSolomon codec = new(Data, Parity);
    private readonly DecodeWorkspace workspace = new(Data, Parity);
    private readonly byte[][] shards = Enumerable.Range(0, Data + Parity).Select(_ => new byte[Size]).ToArray();
    private readonly bool[] present = new bool[Data + Parity];
    private readonly byte[] buffer = new byte[Data * Size];
    private int position, count;
    private bool ended;
    public bool Repaired { get; private set; }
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
        while (!data.IsEmpty)
        {
            int n = Math.Min(data.Length, Capacity - count);
            data[..n].CopyTo(buffer.AsSpan(4 + count));
            count += n;
            data = data[n..];
            if (count == Capacity)
                WriteStripe();
        }
    }

    public void Complete()
    {
        if (count > 0)
            WriteStripe();
    }

    private void WriteStripe()
    {
        BinaryPrimitives.WriteInt32LittleEndian(buffer, count);
        buffer.AsSpan(count + 4).Clear();
        for (int i = 0; i < Data; i++)
            buffer.AsSpan(i * Size, Size).CopyTo(shards[i]);
        codec.EncodeParity(shards);
        Span<byte> hash = stackalloc byte[32];
        foreach (var shard in shards)
        {
            SHA256.HashData(shard, hash);
            file.Write(hash[..16]);
            file.Write(shard);
        }
        count = 0;
    }

    public override int Read(byte[] data, int offset, int length) => Read(data.AsSpan(offset, length));
    public override int Read(Span<byte> data)
    {
        if (position == count && !ReadStripe())
            return 0;
        int n = Math.Min(data.Length, count - position);
        buffer.AsSpan(4 + position, n).CopyTo(data);
        position += n;
        return n;
    }

    private bool ReadStripe()
    {
        if (ended || file.Position == file.Length)
            return false;
        Span<byte> hash = stackalloc byte[32];
        Span<byte> expected = stackalloc byte[16];
        int damaged = 0;
        for (int i = 0; i < shards.Length; i++)
        {
            file.ReadExactly(expected);
            file.ReadExactly(shards[i]);
            SHA256.HashData(shards[i], hash);
            present[i] = expected.SequenceEqual(hash[..16]);
            if (!present[i])
                damaged++;
        }
        if (damaged > Parity)
            throw new InvalidDataException("Too many damaged recovery blocks.");
        if (damaged > 0)
        {
            codec.ReconstructDataInto(shards, present, workspace);
            Repaired = true;
        }
        for (int i = 0; i < Data; i++)
            shards[i].CopyTo(buffer, i * Size);
        count = BinaryPrimitives.ReadInt32LittleEndian(buffer);
        if (count < 1 || count > Capacity || (count < Capacity && file.Position != file.Length))
            throw new InvalidDataException();
        ended = count < Capacity;
        position = 0;
        return true;
    }
}
