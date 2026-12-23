$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $target = 'x86_64-pc-windows-msvc'
    cargo build --locked --release --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed.' }

    $output = Join-Path $PSScriptRoot 'dist\LAN-Scanner.exe'
    $checksum = "$output.sha256"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $output) | Out-Null
    $binary = "target\$target\release\lan-scanner.exe"
    Copy-Item -LiteralPath $binary -Destination $output -Force

    $sourceHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
    $outputHash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sourceHash -ne $outputHash) {
        throw 'EXE verification failed.'
    }

    $fileName = Split-Path -Leaf $output
    $expectedLine = "$outputHash  $fileName`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false, $true)
    [System.IO.File]::WriteAllText($checksum, $expectedLine, $utf8NoBom)

    $rawBytes = [System.IO.File]::ReadAllBytes($checksum)
    if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
        throw 'SHA-256 checksum file must not contain a UTF-8 BOM.'
    }
    $recorded = $utf8NoBom.GetString($rawBytes)
    if ($recorded -cne $expectedLine) {
        throw 'SHA-256 checksum file verification failed.'
    }

    Get-Item -LiteralPath $output, $checksum
}
finally {
    Pop-Location
}
