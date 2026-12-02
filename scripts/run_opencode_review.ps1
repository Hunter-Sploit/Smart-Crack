param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$Phase,

    [Parameter(Mandatory = $true)]
    [string]$SnapshotPath,

    [Parameter(Mandatory = $true)]
    [string]$ReviewPrompt,

    [string]$OpenCodeCliPath
)

$ErrorActionPreference = 'Stop'
$staging = (Resolve-Path -LiteralPath $SnapshotPath).Path
$manifestPath = Join-Path $staging '.codex-review-manifest.txt'
$reviewerPath = Join-Path $staging '.opencode\agents\reviewer.md'
if (!(Test-Path -LiteralPath $manifestPath) -or !(Test-Path -LiteralPath $reviewerPath)) {
    throw 'Snapshot must contain its manifest and restricted reviewer profile.'
}
$profile = Get-Content -LiteralPath $reviewerPath -Raw
foreach ($required in @('action: edit', 'action: shell', 'action: subagent')) {
    if ($profile -notmatch [regex]::Escape($required)) { throw "Reviewer profile missing $required policy." }
}
if (($profile -split "`n" | Select-String -SimpleMatch 'effect: deny').Count -lt 3) {
    throw 'Reviewer profile does not deny edit, shell, and subagent actions.'
}
$reparseItems = Get-ChildItem -LiteralPath $staging -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }
if ($reparseItems) { throw 'Staging snapshot contains a symlink or reparse point.' }
$blocked = Get-ChildItem -LiteralPath $staging -Recurse -Force | Where-Object {
    $_.FullName -match '[\\/](\.git|\.venv|venv|env|\.virtualenv|node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.cache|\.tox|\.nox|dist|build|outputs|cracking_outputs|cracking-output|\.aws|\.ssh|\.config)([\\/]|$)|(^|[\\/])\.env($|\.)' -or
    $_.Name -match '(?i)\.(pem|p12|pfx|key|crt|cer|der|p8|ppk|jks|keystore|sqlite3?|db|hash|pot|wordlist|dump|cracked|restore|rec|session|log|tmp|temp|out)$|^(credentials|secrets|auth|config)\.json$|^wordlist|^id_(rsa|ed25519|ecdsa|dsa)$'
}
if ($blocked) { throw 'Staging snapshot contains a prohibited path or filename.' }

$repoRoot = Split-Path -Parent $PSScriptRoot
$stateRoot = Join-Path $repoRoot '.codex\orchestration'
$workspaceRoot = Join-Path $stateRoot 'workspaces'
$resolvedWorkspaceRoot = [IO.Path]::GetFullPath($workspaceRoot).TrimEnd('\') + '\'
$snapshot = Join-Path $workspaceRoot $Phase
$resolvedSnapshot = [IO.Path]::GetFullPath($snapshot)
if (!$resolvedSnapshot.StartsWith($resolvedWorkspaceRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Phase workspace escaped the ignored orchestration root.'
}
if ([IO.Path]::GetFullPath($staging).Equals($resolvedSnapshot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Pass a fresh staging snapshot; the phase workspace is refreshed in place by this helper.'
}
if ((Test-Path -LiteralPath $snapshot) -and ((Get-Item -LiteralPath $snapshot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Refusing to refresh a phase workspace that is a reparse point.'
}
New-Item -ItemType Directory -Path $snapshot -Force | Out-Null
$copyOutput = & robocopy $staging $snapshot /MIR /R:1 /W:1 /XJ /NFL /NDL /NJH /NJS /NP
$copyExit = $LASTEXITCODE
if ($copyExit -ge 8) { throw "Snapshot refresh failed (robocopy exit $copyExit): $copyOutput" }

$manifestPath = Join-Path $snapshot '.codex-review-manifest.txt'
$manifest = Get-Content -LiteralPath $manifestPath -Raw
$changed = @()
$section = ''
foreach ($line in ($manifest -split "`r?`n")) {
    if ($line -in @('included_files', 'deleted_files', 'sha256')) { $section = $line; continue }
    if ($section -in @('included_files', 'deleted_files') -and $line.Trim()) { $changed += "$section`: $line" }
}

New-Item -ItemType Directory -Path $stateRoot -Force | Out-Null
$statePath = Join-Path $stateRoot "$Phase-reviewer.json"
if ($OpenCodeCliPath) {
    $opencode = (Resolve-Path -LiteralPath $OpenCodeCliPath).Path
} else {
    $cliRoot = Join-Path $env:APPDATA 'ai.opencode.desktop\cli'
    $candidate = Get-ChildItem -LiteralPath $cliRoot -Filter 'opencode-cli.exe' -File -Recurse |
        Sort-Object { try { [version]($_.Directory.Name -replace '-.*$', '') } catch { [version]'0.0' } } -Descending |
        Select-Object -First 1
    if (!$candidate) { throw 'OpenCode bundled CLI not found; pass -OpenCodeCliPath.' }
    $opencode = $candidate.FullName
}

if (Test-Path -LiteralPath $statePath) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($state.snapshot_path -ne $snapshot) { throw 'Stored reviewer session is bound to a different stable workspace.' }
    $sessionId = [string]$state.session_id
    if ($sessionId -notmatch '^ses_[A-Za-z0-9]{16,64}$') { throw 'Invalid local reviewer session state.' }
    Write-Host "Continuing the existing reviewer session for phase $Phase."
} else {
    $sessionId = 'ses_' + [guid]::NewGuid().ToString('N')
    $state = [ordered]@{
        phase = $Phase
        session_id = $sessionId
        snapshot_path = $snapshot
        model = 'opencode/hy4-flash-free'
        created_utc = [DateTime]::UtcNow.ToString('o')
    }
    $temporaryState = "$statePath.tmp"
    $state | ConvertTo-Json | Set-Content -LiteralPath $temporaryState -Encoding utf8
    Move-Item -LiteralPath $temporaryState -Destination $statePath
    Write-Host "Created the phase reviewer session state for $Phase."
}

$manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$changedText = if ($changed.Count) { $changed -join "`n" } else { '(no uncommitted path overlays)' }
$fullPrompt = @"
Use the refreshed snapshot as authoritative; earlier session context may be stale.
Current snapshot manifest SHA256: $manifestHash
Current snapshot manifest:
$manifest
Changed paths in this snapshot:
$changedText

Review request:
$ReviewPrompt
"@

$beforeHashes = @(Get-ChildItem -LiteralPath $snapshot -Recurse -File | Get-FileHash -Algorithm SHA256 | Sort-Object Path | ForEach-Object { "$($_.Hash)  $($_.Path.Substring($snapshot.Length + 1))" })
$runFailure = $null
$runExit = 0
Push-Location $snapshot
try {
    & $opencode run --agent reviewer --model opencode/hy4-flash-free --session $sessionId --title "SmartCrack $Phase reviewer" $fullPrompt
    $runExit = $LASTEXITCODE
} catch {
    $runFailure = $_
} finally {
    Pop-Location
}
$afterHashes = @(Get-ChildItem -LiteralPath $snapshot -Recurse -File | Get-FileHash -Algorithm SHA256 | Sort-Object Path | ForEach-Object { "$($_.Hash)  $($_.Path.Substring($snapshot.Length + 1))" })
$hashChanges = Compare-Object $beforeHashes $afterHashes
if ($hashChanges) { $hashChanges; throw 'Snapshot integrity changed during review.' }
Write-Host 'Snapshot integrity check passed.'
if ($runFailure) { throw $runFailure }
if ($runExit -ne 0) { throw "OpenCode reviewer returned exit code $runExit." }
