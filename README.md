<h1 align="center">GanCrypt</h1>

<p align="center">
  Encrypt, decrypt, and verify files and folders right from Windows File Explorer.
</p>

<p align="center">
  <a href="https://github.com/Nexstrism/GanCrypt/releases"><img alt="Windows x64" src="https://img.shields.io/badge/Windows-x64-6246E9?style=flat-square"></a>
  <a href="src/GanCrypt.App/GanCrypt.csproj"><img alt=".NET 11 and WPF" src="https://img.shields.io/badge/.NET_11-WPF-512BD4?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-16834D?style=flat-square"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#how-encryption-works">Encryption</a> ·
  <a href="#build-from-source">Build from source</a>
</p>

<p align="center">
  <img src="docs/images/encrypt.png" width="46%" alt="GanCrypt Encrypt window showing password strength, cipher choices, compression and recovery options">
  <img src="docs/images/decrypt.png" width="46%" alt="GanCrypt Decrypt window with the Verify without saving action">
</p>

## Quick start

1. Run the Windows x64 MSI from [Releases](https://github.com/Nexstrism/GanCrypt/releases) when available, or [build from source](#build-from-source).
2. Right-click a file and choose **Encrypt with GanCrypt**. For a folder, choose **Encrypt folder with GanCrypt**. On Windows 11, look under **Show more options**.
3. Enter and confirm a password, or select **Generate password**. Choose **Encrypt** to save the encrypted file alongside the selection.
4. Double-click the resulting `.gancrypt` file. Enter the password and any keyfile you used, then choose **Decrypt** or **Verify without saving**.

You can also open GanCrypt directly, drag in files or a folder, and choose where to save the result.

## Features

| Feature | What it does |
| --- | --- |
| **Batch encryption** | Combine a selection into one archive or create one encrypted file per item. |
| **Batch decryption** | Decrypt or verify a mixed selection, check individual results, and retry failed files. |
| **Archive preview** | Review the contents of a verified archive, then save the ZIP or extract it to a new folder. |
| **Password tools** | Generate a random 20-character password, check its estimated strength, or reveal it temporarily. |
| **Optional keyfile** | Require the same keyfile alongside the password when opening a file. |
| **Compression** | Compress individual files with GZip or use Deflate for ZIP archives before encryption. |
| **Recovery data** | Repair up to two damaged blocks per group of ten. With recovery enabled, each output is at least 164 KB. Each group of up to 131,068 encrypted bytes takes 164 KB (164,000 bytes). GanCrypt checks the repaired data before saving. |
| **Verification** | Check the password and authenticate the complete file without saving plaintext. |

GanCrypt preserves original modification dates when possible. If decryption is interrupted, temporary files may contain readable data. Use a private, encrypted drive for sensitive files. Verification clears both password fields when it finishes.

## How encryption works

GanCrypt processes files in chunks. It detects the cipher automatically when opening a container. New files store the original output name inside encrypted, authenticated metadata, so renaming the container does not change the restored filename.

| Cipher | When to use it |
| --- | --- |
| **XChaCha20-Poly1305** | The default for everyday use and large files. Uses libsodium SecretStream. |
| **AES-256-GCM** | Available from GanCrypt 1.3.0. Uses .NET AES-GCM with the Tink AES-GCM-HKDF streaming layout. Limited to 32 GiB of original input per file or archive, before compression. |

GanCrypt derives a 256-bit key with Argon2id using a random 16-byte salt, three passes, and 128 MiB of memory. When a keyfile is selected, its contents contribute to key derivation. The app authenticates the stream before publishing decrypted output.

> [!NOTE]
> The outer filename and approximate file size remain visible. Recovery data helps with limited corruption.

### Libraries

| Component | Role |
| --- | --- |
| [LibSodium.Net](https://www.nuget.org/packages/LibSodium.Net/0.16.0-alpha) and [libsodium](https://doc.libsodium.org/) | Argon2id and [XChaCha20-Poly1305 SecretStream](https://doc.libsodium.org/secret-key_cryptography/secretstream). The .NET wrapper is a prerelease. |
| [.NET cryptography](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm) | AES-256-GCM and HKDF. The AES stream follows [Tink’s published specification](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming). |
| [ReedSolomon](https://www.nuget.org/packages/ReedSolomon/3.1.0) | Error correction for encrypted data. |
| [zxcvbn-core](https://www.nuget.org/packages/zxcvbn-core/7.0.92) | Local password-strength estimates. |
| [WPF](https://learn.microsoft.com/en-us/dotnet/desktop/wpf/overview/) and [WiX](https://wixtoolset.org/) | Windows interface and MSI installer. |

## Build from source

Use Windows with the .NET 11 SDK. In Visual Studio 2026, install the **.NET desktop development** workload, open [GanCrypt.slnx](GanCrypt.slnx), and press **F5**.

From a terminal in the repository root:

```powershell
dotnet build GanCrypt.slnx
dotnet run --project src/GanCrypt.App/GanCrypt.csproj
```

### Run regression checks

The Windows test runner exercises both ciphers, file compatibility, archive recovery and failure handling.

```powershell
dotnet run --project tests/GanCrypt.Tests
```

### Build the installer

The [installer script](installer/Build.ps1) uses WiX 5.0.2 and the published .NET 11 Windows x64 runtime packages for the bundled notices. With WiX available on PATH, run:

```powershell
wix extension add WixToolset.UI.wixext/5.0.2
.\installer\Build.ps1 -UnsignedTest
```

The local test installer is written to `bin\GanCrypt-unsigned-test-x64.msi`.

## License

GanCrypt’s original code is available under the [MIT License](LICENSE). Third-party components retain their own licenses. The installer includes their notices in the setup wizard and in `THIRD-PARTY-NOTICES.txt`.
