$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $target = 'x86_64-pc-windows-msvc'
    cargo build --locked --release --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed.' }

    $output = Join-Path $PSScriptRoot 'dist\LAN-Scanner.exe'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $output) | Out-Null
    $binary = "target\$target\release\lan-scanner.exe"
    Copy-Item -LiteralPath $binary -Destination $output -Force
    if ((Get-FileHash -LiteralPath $binary).Hash -ne (Get-FileHash -LiteralPath $output).Hash) {
        throw 'EXE verification failed.'
    }
    Get-Item -LiteralPath $output
}
finally {
    Pop-Location
}
