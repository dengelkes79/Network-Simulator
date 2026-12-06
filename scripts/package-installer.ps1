param(
    [Parameter(Mandatory)]
    [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$Version,
    [Parameter(Mandatory)]
    [string]$OutputDirectory,
    [string]$InnoCompiler = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$staging = Join-Path ([IO.Path]::GetTempPath()) ('NetworkSimulatorInstaller-' + [guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $OutputDirectory, $staging | Out-Null
$destination = (Resolve-Path -LiteralPath $OutputDirectory).Path

try {
    dotnet publish (Join-Path $root 'Network Simulator.csproj') -c Release -r win-x64 --self-contained true -o $staging
    if ($LASTEXITCODE -ne 0) { throw 'Self-contained publish failed.' }
    Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $staging

    $runtimeInfo = (Get-Content -Raw -LiteralPath (Join-Path $staging 'Network Simulator.runtimeconfig.json') |
        ConvertFrom-Json).runtimeOptions.includedFrameworks
    $packageRoot = (dotnet nuget locals global-packages --list) -replace '^global-packages:\s*', ''
    if ($LASTEXITCODE -ne 0) { throw 'Could not locate the restored runtime packs.' }
    $noticeDirectory = Join-Path $staging 'ThirdPartyNotices'
    foreach ($runtime in @('Microsoft.NETCore.App', 'Microsoft.WindowsDesktop.App')) {
        $resolved = $runtimeInfo | Where-Object name -eq $runtime
        if (!$resolved.version) { throw "Self-contained runtime metadata is missing ($runtime)." }
        $pack = Join-Path $packageRoot "$($runtime.ToLowerInvariant()).runtime.win-x64/$($resolved.version)"
        $license = Get-ChildItem -LiteralPath $pack -File | Where-Object Name -Match '^LICENSE(\.TXT)?$'
        if (!$license) { throw "Runtime license is missing ($runtime)." }
        Copy-Item -LiteralPath $license.FullName -Destination (Join-Path $noticeDirectory "$runtime.LICENSE.txt")
        $notices = Join-Path $pack 'THIRD-PARTY-NOTICES.TXT'
        if (Test-Path -LiteralPath $notices -PathType Leaf) {
            Copy-Item -LiteralPath $notices -Destination (Join-Path $noticeDirectory "$runtime.THIRD-PARTY-NOTICES.txt")
        }
    }
    $innoLicense = Join-Path (Split-Path -Parent $InnoCompiler) 'license.txt'
    if (Test-Path -LiteralPath $innoLicense -PathType Leaf) {
        Copy-Item -LiteralPath $innoLicense -Destination (Join-Path $noticeDirectory 'Inno-Setup-LICENSE.txt')
    }

    foreach ($path in @('Network Simulator.exe', 'hostfxr.dll', 'PresentationFramework.dll', 'README.md', 'LICENSE',
            'ThirdPartyNotices/README.md', 'ThirdPartyNotices/PacketTracerFormat.txt',
            'ThirdPartyNotices/PacketTracerFormat.GPL-3.0.txt', 'ThirdPartyNotices/Microsoft.NETCore.App.THIRD-PARTY-NOTICES.txt')) {
        if (!(Test-Path -LiteralPath (Join-Path $staging $path) -PathType Leaf)) {
            throw "Required installer payload file is missing ($path)."
        }
    }
    $excluded = Get-ChildItem -LiteralPath $staging -Recurse -File |
        Where-Object { $_.Extension -match '^\.(pkt|pka|cetopology|cesx|pcap|pcapng)$' }
    if ($excluded) { throw 'Lab, exam, or packet capture files were found in the installer payload.' }

    & $InnoCompiler '/Qp' "/DAppVersion=$($Version.Substring(1))" "/DPayload=$staging" "/DPackageOutput=$destination" (Join-Path $root 'installer/NetworkSimulator.iss')
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed.' }

    $name = "Network-Simulator-$Version-win-x64-setup.exe"
    $file = Join-Path $destination $name
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$file.sha256" -Encoding ascii -Value "$hash  $name"
}
finally {
    $resolved = (Resolve-Path -LiteralPath $staging).Path
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    if ($resolved.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
