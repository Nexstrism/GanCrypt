using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;

namespace GanCrypt;

// Tink AES256_GCM_HKDF_1MB, with the GanCrypt prefix as associated data.
// https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming
internal sealed class AesSegments : IDisposable
{
    internal const int HeaderSize = 40;
    internal const int TagSize = 16;
    internal const long InputLimit = 32L * 1024 * 1024 * 1024;
    // Allow bounded ZIP/GZip framing overhead above the original input limit.
    internal const long PayloadLimit = InputLimit + 32L * 1024 * 1024;
    private readonly AesGcm cipher;
    private readonly byte[] nonce = new byte[12];
    private uint index;

    internal AesSegments(byte[] key, ReadOnlySpan<byte> header)
    {
        if (header[^HeaderSize] != HeaderSize)
            throw new InvalidDataException("Invalid AES stream header.");
        header[^7..].CopyTo(nonce);
        Span<byte> derived = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, derived, header.Slice(header.Length - 39, 32),
                header[..^HeaderSize]);
            cipher = new AesGcm(derived, TagSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    internal static void Initialize(Span<byte> header)
    {
        header[0] = HeaderSize;
        RandomNumberGenerator.Fill(header[1..]);
    }

    internal void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt, bool final)
    {
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(7, 4), index++);
        nonce[11] = final ? (byte)1 : (byte)0;
        if (encrypt)
            cipher.Encrypt(nonce, input, output[..^TagSize], output[^TagSize..]);
        else
            cipher.Decrypt(nonce, input[..^TagSize], input[^TagSize..], output);
    }

    public void Dispose() => cipher.Dispose();
}

internal sealed class AesSizeException() : IOException(
    "AES-256-GCM supports up to 32 GiB per file or archive. Use XChaCha20-Poly1305 for larger inputs.");
