#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Runs the native Windows process-tree suite (tests/windows_process_tree.rs) against an existing
  provisioning and writes a machine-readable result.
.DESCRIPTION
  Non-elevated: it never provisions, never needs a UAC prompt and never pushes anything. It is
  NOT read-only towards the host: like every sandbox launch it scans every attached folder of the
  provisioning, protects new repository metadata the user created there and writes the scan
  marker and findings in the provisioning folder. Preconditions: an interactive session of the
  provisioning user (a scheduled task must use "Run only when user is logged on"), no werkWorker
  session of that user open (it holds the sandbox), `ww sandbox review` empty, and ideally a
  provisioning without attached folders. The suite itself (timeout, cancel, abort, host crash and restart,
  process budget, console budget, resource limits, DNS and network witnesses, offline Cargo) is
  run by scripts/validate-windows-process-tree.py exactly as the qualification does; this script
  only wraps it and reduces the outcome to names and verdicts. The result holds no command
  output and no content, only pass/fail per test, totals and the validator's list of missing acceptance evidence, durations, exit codes
  and the ww version.
  Everything it creates (evidence, a private Cargo target directory) lives in one directory
  under %TEMP% that is removed at the end, also after a failure.
.PARAMETER Manifest
  Path of the provisioning.json of the sandbox to test (see `ww sandbox status`).
.PARAMETER ResultFile
  Where to write the result JSON. It must not exist; it is never overwritten.
.PARAMETER BindAddress
  Assigned non-loopback IPv4 address for the controlled network witness. Default: the first
  address of an up, non-loopback adapter.
.EXAMPLE
  pwsh scripts/run-native-suite.ps1 -Manifest C:\werkWorker\runtime\provisioning.json `
      -ResultFile C:\runner\results\native-suite.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$ResultFile,
    [string]$BindAddress
)
$ErrorActionPreference = 'Stop'

# Reduces the suite log to verdicts. Pure: no output text is kept. With --nocapture a test that
# prints output has its verdict on a later line, so names are collected from the `test X ... `
# prefix, failures from the `failures:` name list and totals from the `test result:` lines.
function Get-SuiteVerdicts {
    param([string]$LogText)
    $failed = @{}
    foreach ($block in [regex]::Matches($LogText, '(?m)^failures:\r?\n((?:    \S+\r?\n?)+)')) {
        foreach ($name in ($block.Groups[1].Value -split '\r?\n')) {
            if ($name.Trim()) { $failed[$name.Trim()] = $true }
        }
    }
    $tests = @()
    $seen = @{}
    foreach ($match in [regex]::Matches($LogText, '(?m)^test (\S+) \.\.\. (.*)$')) {
        $name = $match.Groups[1].Value
        if ($seen.ContainsKey($name)) { continue }
        $seen[$name] = $true
        $inline = $match.Groups[2].Value.Trim()
        $result = if ($failed.ContainsKey($name) -or $inline -match '^FAILED') { 'FAILED' }
            elseif ($inline -match '^ignored') { 'ignored' }
            else { 'ok' }
        $tests += [ordered]@{ name = $name; result = $result }
    }
    $totals = [ordered]@{ passed = 0; failed = 0; ignored = 0; suites_failed = 0 }
    foreach ($match in [regex]::Matches($LogText, '(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored')) {
        $totals.passed += [int]$match.Groups[2].Value
        $totals.failed += [int]$match.Groups[3].Value
        $totals.ignored += [int]$match.Groups[4].Value
        if ($match.Groups[1].Value -eq 'FAILED') { $totals.suites_failed++ }
    }
    [ordered]@{ tests = $tests; totals = $totals }
}
# Dot-source this file to reuse Get-SuiteVerdicts (used by its own test).
if ($MyInvocation.InvocationName -eq '.') { return }

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Validator = Join-Path $PSScriptRoot 'validate-windows-process-tree.py'
$Utf8 = [Text.UTF8Encoding]::new($false)
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($Identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the native suite in a normal, non-elevated terminal; it checks the sandbox from the ordinary host token.'
}
$Manifest = (Resolve-Path -LiteralPath $Manifest).Path
$ResultFile = [IO.Path]::GetFullPath($ResultFile)
if (Test-Path -LiteralPath $ResultFile) { throw "Result file exists and is never overwritten: $ResultFile" }
$ResultParent = Split-Path -Parent $ResultFile
if (-not (Test-Path -LiteralPath $ResultParent -PathType Container)) {
    throw "Result directory does not exist: $ResultParent"
}
if (-not $BindAddress) {
    $BindAddress = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.AddressState -eq 'Preferred' } |
        Select-Object -First 1).IPAddress
    if (-not $BindAddress) { throw 'No non-loopback IPv4 address found; pass -BindAddress.' }
}
$Python = (Get-Command python.exe -CommandType Application -ErrorAction Stop).Source
$CargoToml = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw
$Version = [regex]::Match($CargoToml, '(?ms)^\[package\]\s+.*?^version = "([^"]+)"').Groups[1].Value

$TempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$Evidence = Join-Path $TempRoot ('ww-native-suite-' + [guid]::NewGuid().ToString('N'))
$Started = [DateTime]::UtcNow
$Timer = [Diagnostics.Stopwatch]::StartNew()
$Result = [ordered]@{
    schema = 1
    mode = 'native-suite'
    ww_version = $Version
    started_utc = $Started.ToString('o')
    status = 'NOT_RUN'
    passed = $false
}
try {
    New-Item -ItemType Directory -Path $Evidence | Out-Null
    $PreflightExit = $null
    & $Python $Validator preflight --evidence (Join-Path $Evidence 'preflight') --require-windows11-x64 | Out-Null
    $PreflightExit = $LASTEXITCODE
    if ($PreflightExit -ne 0) {
        $Result.status = 'INFRASTRUCTURE_BLOCKED'
        $Result.exit_codes = [ordered]@{ preflight = $PreflightExit }
    } else {
        & $Python $Validator suite --source $RepoRoot --manifest $Manifest `
            --evidence (Join-Path $Evidence 'suite') --bind-address $BindAddress | Out-Null
        $SuiteExit = $LASTEXITCODE
        $LogFile = Join-Path $Evidence 'suite/mandatory-suite.log'
        $ReceiptFile = Join-Path $Evidence 'suite/mandatory-suite-result.json'
        $Log = if (Test-Path -LiteralPath $LogFile) { Get-Content -LiteralPath $LogFile -Raw -Encoding UTF8 } else { '' }
        $Receipt = if (Test-Path -LiteralPath $ReceiptFile) {
            Get-Content -LiteralPath $ReceiptFile -Raw -Encoding UTF8 | ConvertFrom-Json
        }
        $Verdicts = Get-SuiteVerdicts -LogText $Log
        $Result.exit_codes = [ordered]@{ preflight = $PreflightExit; suite = $SuiteExit }
        $Result.tests = $Verdicts.tests
        $Result.totals = $Verdicts.totals
        # The acceptance evidence is the validator's own list, never a copy of it.
        $Result.missing_acceptance_evidence = @(if ($Receipt) { $Receipt.missing_acceptance_evidence })
        $Result.passed = ($SuiteExit -eq 0) -and [bool]($Receipt -and $Receipt.passed -eq $true) -and
            ($Result.missing_acceptance_evidence.Count -eq 0) -and
            ($Verdicts.totals.failed -eq 0) -and ($Verdicts.totals.suites_failed -eq 0) -and
            (@($Verdicts.tests | Where-Object { $_.result -eq 'FAILED' }).Count -eq 0)
        $Result.status = if ($Result.passed) { 'PASS' } else { 'FAIL' }
    }
} catch {
    $Result.status = 'ERROR'
    $Result.error = $_.Exception.Message
} finally {
    $Timer.Stop()
    $Result.duration_seconds = [math]::Round($Timer.Elapsed.TotalSeconds, 1)
    # Only the directory this run created, and only below %TEMP%.
    $Full = [IO.Path]::GetFullPath($Evidence)
    if ($Full.StartsWith($TempRoot, [StringComparison]::OrdinalIgnoreCase) -and
            (Split-Path -Leaf $Full) -like 'ww-native-suite-*' -and (Test-Path -LiteralPath $Full)) {
        Remove-Item -LiteralPath $Full -Recurse -Force -ErrorAction SilentlyContinue
    }
    $Result.temp_removed = -not (Test-Path -LiteralPath $Full)
    # CreateNew: a file that appeared meanwhile is never overwritten.
    $Stream = [IO.File]::Open($ResultFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $Bytes = $Utf8.GetBytes(($Result | ConvertTo-Json -Depth 6) + "`n")
        $Stream.Write($Bytes, 0, $Bytes.Length)
    } finally { $Stream.Dispose() }
}
Write-Host "Native suite: $($Result.status) in $($Result.duration_seconds) s. Result: $ResultFile"
if ($Result.Contains('totals')) {
    # The host-crash case leaves a synthetic unfinished-run receipt (incomplete-run.json) by design.
    Write-Host 'The sandbox now needs `ww sandbox remove` and `ww sandbox setup` (the host-crash case of the suite leaves a synthetic unfinished-run receipt; `ww sandbox doctor` shows cleanup_required until then).'
}
if ($Result.status -ne 'PASS') { exit 1 }
