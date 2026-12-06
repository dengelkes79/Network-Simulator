param(
    [Parameter(Mandatory)]
    [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$Version,
    [Parameter(Mandatory)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot '../Network Simulator.csproj'
$staging = Join-Path ([IO.Path]::GetTempPath()) ('NetworkSimulator-' + [guid]::NewGuid())
$artifact = "Network-Simulator-$Version-win-x64.zip"
New-Item -ItemType Directory -Force -Path $OutputDirectory, $staging | Out-Null

try {
    dotnet publish $project -c Release -r win-x64 --self-contained false -o $staging
    if ($LASTEXITCODE -ne 0) { throw 'Windows publish failed.' }

    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../README.md') -Destination $staging

    foreach ($path in @('Network Simulator.exe', 'Network Simulator.dll', 'LICENSE', 'README.md',
            'ThirdPartyNotices/README.md', 'ThirdPartyNotices/PacketTracerFormat.txt',
            'ThirdPartyNotices/PacketTracerFormat.GPL-3.0.txt')) {
        if (!(Test-Path -LiteralPath (Join-Path $staging $path) -PathType Leaf)) {
            throw "Required release file is missing ($path)."
        }
    }

    $excluded = Get-ChildItem -LiteralPath $staging -Recurse -File |
        Where-Object { $_.Extension -match '^\.(pkt|pka|cetopology|cesx|pcap|pcapng)$' }
    if ($excluded) { throw 'Lab, exam, or packet capture files were found in the publish output.' }

    $destination = Join-Path $OutputDirectory $artifact
    Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $destination -Force
    $hash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$destination.sha256" -Encoding ascii -Value "$hash  $artifact"
}
finally {
    # Only remove this run's unique staging directory under the system temporary directory.
    $resolved = (Resolve-Path -LiteralPath $staging).Path
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    if ($resolved.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
