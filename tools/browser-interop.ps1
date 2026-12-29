<#
    Browser interop check for H3Server — the counterpart of `H3Get --interop` for the server side.

    Starts H3Server, launches a headless Chrome or Edge on https://localhost:<port>/browser, waits for
    the page to post its verdict back to /report and prints what the server logged. Exits 0 only if
    every check passed, so this can gate a build.

    Two browser flags are unavoidable and neither is a workaround for a defect on our side:

      --ignore-certificate-errors-spki-list=<pin>   The certificate is self-signed. This pins the exact
                                                    key instead of installing a CA in the machine's
                                                    trust store, which a test script has no business
                                                    doing. The pin comes from the server's own startup
                                                    output, so it is never stale.
      --enable-features=EnableWebTransportDraft07   Chrome's WebTransport client offers draft-02 by
                                                    default and hides draft-07 behind this flag
                                                    (net/quic/dedicated_web_transport_http3_client.cc).
                                                    We implement draft-17 and still take the drafts
                                                    back to 07, but not 02, so without the flag the
                                                    browser refuses the session with
                                                    net::ERR_METHOD_NOT_SUPPORTED.

    The certificate is deliberately short-lived: WebTransport authenticates it by hash
    (serverCertificateHashes), and that only accepts an ECDSA P-256 certificate valid for at most 14
    days. The page gets the hash from the server, so nothing has to be copied by hand.

    -MlKem starts the server with --mlkem, which prefers the post-quantum hybrid X25519MLKEM768
    (draft-ietf-tls-ecdhe-mlkem). Chrome and Edge offer it by default, so every connection
    must then have negotiated it: the server logs the group of each handshake, and one with another
    group fails the run even when all checks passed.
#>

[CmdletBinding()]
param(
    [ValidateSet('chrome', 'edge')] [string] $Browser = 'chrome',
    [int] $Port = 4433,
    [int] $TimeoutSeconds = 60,
    [string] $Configuration = 'Release',
    [switch] $MlKem
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$workDir  = Join-Path ([System.IO.Path]::GetTempPath()) "h3-browser-interop"
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$serverLog     = Join-Path $workDir 'server.log'
$serverErr     = Join-Path $workDir 'server.err'
$browserProfile = Join-Path $workDir "profile-$Browser"

$browserPaths = @{
    chrome = @(
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    edge = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
    )
}

$browserExe = $browserPaths[$Browser] | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $browserExe) {
    Write-Error "$Browser not found. Looked in: $($browserPaths[$Browser] -join ', ')"
}
Write-Host "Browser: $browserExe ($((Get-Item $browserExe).VersionInfo.ProductVersion))"

# ---- build and start the server -------------------------------------------------------------

Write-Host "Building H3Server ($Configuration) …"
dotnet build (Join-Path $repoRoot 'samples\H3Server\H3Server.csproj') --configuration $Configuration --nologo `
             -consoleLoggerParameters:ErrorsOnly
if ($LASTEXITCODE -ne 0) { Write-Error 'Build failed.' }

$serverExe = Join-Path $repoRoot "samples\H3Server\bin\$Configuration\net11.0\H3Server.exe"
$serverArgs = @(
    "$Port",
    "--cert=$(Join-Path $workDir 'browser-interop.pfx')",
    '--cert-days=13'
)
if ($MlKem) { $serverArgs += '--mlkem' }

# A stale certificate from an earlier run would still be loaded (it is only replaced once expired),
# so its hash and pin stay correct — but a leftover from a *different* port or host would not, and
# regenerating costs nothing.
Remove-Item -Force (Join-Path $workDir 'browser-interop.pfx') -ErrorAction SilentlyContinue
Remove-Item -Force $serverLog, $serverErr -ErrorAction SilentlyContinue

# Every process of the headless browser, found by its profile directory. The process Start-Process
# returns is not the browser that stays: Edge, killed by that id alone, left about 15 processes
# behind, and the next run handed its URL to them, with the previous run's SPKI pin, so not a single
# datagram arrived. Matching the profile leaves the user's own browser alone.
function Stop-InteropBrowser {
    $ids = @(Get-CimInstance Win32_Process -Filter "Name='$([System.IO.Path]::GetFileName($browserExe))'" |
             Where-Object { $_.CommandLine -and $_.CommandLine.Contains($browserProfile) } |
             ForEach-Object { $_.ProcessId })
    if ($ids.Count -eq 0) { return }
    Stop-Process -Id $ids -Force -ErrorAction SilentlyContinue
    Wait-Process -Id $ids -Timeout 15 -ErrorAction SilentlyContinue   # until the profile is unlocked
}
Stop-InteropBrowser   # left over by an earlier run that was cut short
Remove-Item -Recurse -Force $browserProfile -ErrorAction SilentlyContinue

$server = Start-Process -FilePath $serverExe -ArgumentList $serverArgs -PassThru -WindowStyle Hidden `
                        -RedirectStandardOutput $serverLog -RedirectStandardError $serverErr
try {
    # Wait for the startup banner rather than sleeping a fixed amount: the pin has to be there.
    $pin = $null
    $startupDeadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $startupDeadline) {
        $line = Get-Content $serverLog -ErrorAction SilentlyContinue | Where-Object { $_ -like 'SPKI pin:*' }
        if ($line) { $pin = $line.Split(' ')[2]; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $pin) {
        Get-Content $serverErr -ErrorAction SilentlyContinue | Write-Host
        Write-Error 'Server did not report an SPKI pin — see the output above.'
    }
    Write-Host "SPKI pin: $pin"

    # ---- run the browser --------------------------------------------------------------------

    $browserArgs = @(
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        "--user-data-dir=$browserProfile",
        "--origin-to-force-quic-on=localhost:$Port",   # no Alt-Svc source, so point it at HTTP/3 directly
        "--ignore-certificate-errors-spki-list=$pin",
        '--enable-features=EnableWebTransportDraft07',
        "https://localhost:$Port/browser"
    )
    $browserProcess = Start-Process -FilePath $browserExe -ArgumentList $browserArgs -PassThru -WindowStyle Hidden
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $done = $false
        while ((Get-Date) -lt $deadline) {
            if ((Get-Content $serverLog -Raw -ErrorAction SilentlyContinue) -match 'checks passed') { $done = $true; break }
            Start-Sleep -Milliseconds 300
        }
    }
    finally {
        Stop-Process -Id $browserProcess.Id -Force -ErrorAction SilentlyContinue
        Stop-InteropBrowser
    }

    # ---- report -----------------------------------------------------------------------------

    Write-Host ''
    Get-Content $serverLog | Select-Object -Skip 1 | Write-Host

    if (-not $done) {
        Write-Host ''
        Write-Error "No report within $TimeoutSeconds s. The server log above is the whole story: no `"New connection`" line means not a single datagram arrived."
    }

    $summary  = (Get-Content $serverLog | Where-Object { $_ -match 'checks passed' } | Select-Object -Last 1)
    $checksOk = $summary -match '(\d+)/(\d+) checks passed' -and $matches[1] -eq $matches[2]

    # "✓ Handshake complete: <group> / <suite> / <signature>", once per connection.
    $groups = @(Get-Content $serverLog | ForEach-Object { if ($_ -match 'Handshake complete: (\S+)') { $matches[1] } })
    $groupSummary = ($groups | Group-Object | ForEach-Object { "$($_.Count)× $($_.Name)" }) -join ', '
    Write-Host ''
    Write-Host "Key exchange: $($groups.Count) handshake(s): $groupSummary"
    $groupsOk = -not $MlKem -or ($groups.Count -gt 0 -and -not ($groups | Where-Object { $_ -ne 'X25519MlKem768' }))

    Write-Host ''
    if ($checksOk -and $groupsOk) {
        $pq = if ($MlKem) { ', every connection over X25519MLKEM768' } else { '' }
        Write-Host "${Browser}: all checks passed$pq." -ForegroundColor Green
        exit 0
    }
    if (-not $checksOk) { Write-Host "${Browser}: $summary" -ForegroundColor Red }
    if (-not $groupsOk) { Write-Host "${Browser}: -MlKem, but not every connection negotiated X25519MLKEM768." -ForegroundColor Red }
    exit 1
}
finally {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
}
