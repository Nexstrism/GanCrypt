param(
    [string]$Wix = "wix",
    [string]$SignTool = "signtool.exe",
    [string]$Thumbprint,
    [string]$TimestampUrl,
    [switch]$UnsignedTest
)
$ErrorActionPreference = "Stop"
$project = Split-Path $PSScriptRoot
$publish = Join-Path $project "src\GanCrypt.App\bin\Release\net11.0-windows\win-x64\publish"
Set-Location $project
function Sign-Artifact([string]$Path) {
    & $SignTool sign /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $Path
    if ($LASTEXITCODE) { throw "Signing failed for $Path" }
    & $SignTool verify /pa /tw $Path
    if ($LASTEXITCODE) { throw "Signature verification failed for $Path" }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or !$signature.TimeStamperCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $Thumbprint) { throw "Unexpected signature for $Path" }
}

if (!$UnsignedTest) {
    if ($Thumbprint -notmatch '^[0-9a-fA-F]{40}$' -or $TimestampUrl -notmatch '^https://') {
        throw "Supply a code signing certificate thumbprint and HTTPS timestamp URL."
    }
    Get-Command $SignTool -CommandType Application | Out-Null
}
$app = "$project\src\GanCrypt.App\GanCrypt.csproj"
$options = @('-r','win-x64','-p:SelfContained=true','-p:PublishSingleFile=true',
    '-p:DebugType=None','-p:GanCryptRelease=true','-p:Configuration=Release')
dotnet restore $app @options --locked-mode
if ($LASTEXITCODE) { throw "Release restore failed" }
dotnet publish $app @options --no-restore
if ($LASTEXITCODE) { throw "Publish failed" }

$packages = (dotnet nuget locals global-packages --list) -replace '^global-packages: ', ''
$assets = Get-Content "$project\src\GanCrypt.App\obj\project.assets.json" -Raw | ConvertFrom-Json
$packs = $assets.project.frameworks.'net11.0-windows'.downloadDependencies
$runtimePack = $packs | Where-Object name -eq "Microsoft.NETCore.App.Runtime.win-x64"
if ($runtimePack.version -notmatch '^\[([^,]+),\s*\1\]$') { throw "Cannot identify the published runtime version" }
$runtimeVersion = $Matches[1]
$runtime = Join-Path $packages "microsoft.netcore.app.runtime.win-x64\$runtimeVersion"
$licenses = Join-Path $PSScriptRoot "Licenses"
$notices = @(
    "zxcvbn-core 7.0.92 | Password strength estimates"
    (Get-Content -Encoding UTF8 -Raw "$packages\zxcvbn-core\7.0.92\LICENSE")
    "ReedSolomon 3.1.0 | MIT License"
    (Get-Content -Encoding UTF8 -Raw "$packages\reedsolomon\3.1.0\LICENSE")
    "LibSodium.Net 0.16.0-alpha | Copyright 2025 | Apache License 2.0"
    (Get-Content -Encoding UTF8 -Raw "$licenses\Apache-2.0.txt")
    "libsodium 1.0.20.1 | ISC License"
    (Get-Content -Encoding UTF8 -Raw "$packages\libsodium\1.0.20.1\LICENSE")
    ".NET Runtime ${runtimeVersion} | MIT License"
    (Get-Content -Encoding UTF8 -Raw "$runtime\LICENSE.TXT")
    "Windows Desktop Runtime and WPF ${runtimeVersion} | MIT License"
    (Get-Content -Encoding UTF8 -Raw "$packages\microsoft.windowsdesktop.app.runtime.win-x64\${runtimeVersion}\LICENSE")
    "WiX Toolset UI Extension 5.0.2 | Microsoft Reciprocal License"
    "Source: https://github.com/wixtoolset/wix/tree/aa65968c419420d32e3e1b647aea0082f5ca5b78"
    (Get-Content -Encoding UTF8 -Raw "$licenses\WiX-MS-RL.txt")
    "WPF third-party notices"
    (Get-Content -Encoding UTF8 -Raw "$licenses\WPF-Notices.txt")
    ".NET Runtime third-party notices"
    (Get-Content -Encoding UTF8 -Raw "$runtime\THIRD-PARTY-NOTICES.TXT")
) -join "`n`n"
$notices | Set-Content -Encoding UTF8 "$publish\THIRD-PARTY-NOTICES.txt"

$intro = @"
GanCrypt | Installation and security notice

This installation adds GanCrypt to your Windows account, associates .gancrypt files with the app, and adds encryption and decryption commands to File Explorer.

GanCrypt uses Argon2id to derive a key from your password and either XChaCha20-Poly1305 or AES-256-GCM to encrypt and authenticate file contents. AES-256-GCM supports up to 32 GiB of original input per file or archive. GanCrypt versions before 1.3.0 cannot open AES files. New files contain an authenticated, encrypted output name. The outer filename and approximate size remain visible. Earlier containers do not authenticate filenames. The original file remains on disk unless you explicitly replace it.

Keep a separate backup and verify that you can decrypt a test file. GanCrypt cannot recover a lost password. A short or predictable password may leave your files vulnerable. Decrypted files are readable by anyone with access to them. Windows is asked to delete unfinished files when their handles close. A power failure or interruption during final publication can still leave plaintext on disk. Keep a separate copy of any keyfile. Losing it prevents recovery.

GanCrypt has not undergone an independent security audit. The licenses below apply to the listed third-party components.

Third-party licenses and notices
"@
$text = $intro + "`n`n" + $notices
$rtf = $text.Replace('\','\\').Replace('{','\{').Replace('}','\}').Replace("`r`n","`n").Replace("`n","\par`n")
$rtf = [regex]::Replace($rtf, '[^\x00-\x7f]', { param($m) '\u' + [int][char]$m.Value + '?' })
$rtf = '{\rtf1\ansi\deff0{\fonttbl{\f0 Segoe UI;}}\f0\fs20 ' + $rtf + '}'
$rtf | Set-Content -Encoding ASCII "$PSScriptRoot\Notice.rtf"
$msi = "$project\bin\GanCrypt-x64.msi"
if ($UnsignedTest) {
    $msi = "$project\bin\GanCrypt-unsigned-test-x64.msi"
} else {
    Sign-Artifact "$publish\GanCrypt.exe"
    $msi = "$project\bin\GanCrypt-pending-x64.msi"
}
& $Wix build -ext WixToolset.UI.wixext -arch x64 -d "Publish=$publish" "$PSScriptRoot\GanCrypt.wxs" -o $msi
if ($LASTEXITCODE) { throw "Installer build failed" }
if (!$UnsignedTest) {
    Sign-Artifact $msi
    Move-Item -LiteralPath $msi -Destination "$project\bin\GanCrypt-x64.msi" -Force
}
