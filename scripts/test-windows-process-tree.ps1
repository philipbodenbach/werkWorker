#!/usr/bin/env pwsh
<#
Full native acceptance of the Windows process-tree profile (manual; never run by pull_request or push).
Qualification mode (elevated shell, ordinary interactive host user): builds the package, installs it,
provisions two separate sandboxes with the installed helpers (`ww-windows-provision --request`, current
schema 17) and runs the mandatory suite plus the installed-start check. Prepared mode: the same checks
against two sandboxes that were provisioned before (-SuiteManifest, -InstalledManifest), from a normal
unelevated shell. -PreflightOnly only verifies the host. For the suite alone against the one sandbox
`ww sandbox setup` created, use scripts/run-native-suite.ps1.
The suite ends with the host-death cell, which leaves incomplete-run.json in its provisioning on
purpose: that sandbox is blocked (`cleanup_required`) until it is removed and set up again. The
provisionings this script creates are never removed automatically; the commands are printed at the end.
#>
[CmdletBinding(DefaultParameterSetName = 'Qualification')]
param(
    [Parameter(Mandatory = $true)][string]$EvidenceRoot,
    [Parameter(Mandatory = $true, ParameterSetName = 'Qualification')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Prepared')][string]$BindAddress,
    [Parameter(ParameterSetName = 'Qualification')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Prepared')][string]$Archive,
    [Parameter(Mandatory = $true, ParameterSetName = 'Prepared')]
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ArchiveSha256,
    [Parameter(Mandatory = $true, ParameterSetName = 'Prepared')][string]$SuiteManifest,
    [Parameter(Mandatory = $true, ParameterSetName = 'Prepared')][string]$InstalledManifest,
    [Parameter(ParameterSetName = 'Prepared')]
    [Parameter(ParameterSetName = 'Qualification')][string]$RustProbe,
    [Parameter(Mandatory = $true, ParameterSetName = 'Preflight')][switch]$PreflightOnly,
    [Parameter(ParameterSetName = 'Qualification')][ValidateRange(0,4)][int[]]$InstalledToolchainIndices = @(),
    [switch]$RequireWindows11
)
$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Prepared = $PSCmdlet.ParameterSetName -eq 'Prepared'
$BuildPackage = -not $Archive
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = [Security.Principal.WindowsPrincipal]::new($Identity)
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
if (Test-Path -LiteralPath $EvidenceRoot) { throw 'Choose a new evidence directory; previous installations are never reused.' }
New-Item -ItemType Directory -Path $EvidenceRoot | Out-Null
$Utf8 = [Text.UTF8Encoding]::new($false)
function Write-JsonFile($Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 20) + "`n", $Utf8)
}
$Acceptance = Join-Path $PSScriptRoot 'validate-windows-process-tree.py'
$ResultFile = Join-Path $EvidenceRoot 'qualification-result.json'
$Result = [ordered]@{
    mode = $PSCmdlet.ParameterSetName
    archive_sha256 = $null
    suite_setup_exit = $null
    mandatory_suite_exit = $null
    installed_setup_exit = $null
    installed_start_exit = $null
    qualified = $false
    gates_passed = $false
    status = 'NOT_RUN'
    host_preflight = $null
    preparation = @{ status = 'NOT_RUN' }
}
$PreparationStage = 'host_preflight'
try {
if ($Prepared -and $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Prepared acceptance must start in the normal non-elevated host process.'
}
$Python = (Get-Command python.exe -CommandType Application -ErrorAction Stop).Source
$PreflightDir = Join-Path $EvidenceRoot 'preflight'
$PreflightArgs = @('preflight', '--evidence', $PreflightDir)
if ($RequireWindows11 -or $Prepared) { $PreflightArgs += '--require-windows11-x64' }
& $Python $Acceptance @PreflightArgs
$PreflightExit = $LASTEXITCODE
$PreflightFile = Join-Path $PreflightDir 'preflight-result.json'
$Preflight = if (Test-Path -LiteralPath $PreflightFile) {
    Get-Content -LiteralPath $PreflightFile -Raw -Encoding UTF8 | ConvertFrom-Json
}
$Result.host_preflight = @{
    exit_code = $PreflightExit
    status = $Preflight.status
    error = $Preflight.error
    evidence = 'preflight/preflight-result.json'
}
if ($PreflightExit -ne 0 -or $Preflight.status -ne 'READY') {
    $Result.status = 'INFRASTRUCTURE_BLOCKED'
    Write-JsonFile $ResultFile $Result
    throw "Native host preflight failed before package build or provisioning. $($Preflight.error)"
}
if ($PreflightOnly) {
    Write-JsonFile $ResultFile $Result
    Write-Host "Verified ordinary acceptance host. Evidence: $PreflightFile"
    return
}
if (-not $Prepared -and -not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $Result.status = 'INFRASTRUCTURE_BLOCKED'
    $Result.error = 'Use -SuiteManifest, -InstalledManifest, -Archive and -ArchiveSha256 for separately provisioned acceptance in this normal host.'
    Write-JsonFile $ResultFile $Result
    throw $Result.error
}
    $PreparationStage = 'original_probe_input'
    if (-not $RustProbe) { $RustProbe = Join-Path $RepoRoot 'target/native-psec-list-9416c0b059e6/runtime/probe.exe' }
    $RustProbe = (Resolve-Path -LiteralPath $RustProbe).Path
    $Result.rust_probe = @{ path = $RustProbe; sha256 = (Get-FileHash -LiteralPath $RustProbe -Algorithm SHA256).Hash.ToLowerInvariant() }
    if ($Result.rust_probe.sha256 -ne '3741d2c99cb07ab5b07a450baa2d72f5bfce37826507d598f8bf29d48705caa0') {
        throw 'Rust probe does not match the original acceptance executable.'
    }
    $PreparationStage = 'package_build'
    $SmokeBuildArgs = @()
    if ($BuildPackage) {
        # Diagnostic source snapshots must never share the product's binary output.
        # Cargo freshness records alone do not prove a shared top-level EXE's origin.
        $PackageDirectory = Join-Path $EvidenceRoot 'built-package'
        $TreePreviousCargoTargetDir = $env:CARGO_TARGET_DIR
        try {
            $env:CARGO_TARGET_DIR = Join-Path $EvidenceRoot 'product-build'
            & (Join-Path $PSScriptRoot 'package-release.ps1') -OutputDirectory $PackageDirectory
            if ($LASTEXITCODE -ne 0) { throw 'Native package build failed.' }
        } finally {
            [Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', $TreePreviousCargoTargetDir, 'Process')
        }
        $Manifest = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw
        $Version = [regex]::Match($Manifest, '(?ms)^\[package\]\s+.*?^version = "([0-9]+\.[0-9]+\.[0-9]+)"').Groups[1].Value
        if (-not $Version) { throw 'Missing stable package version.' }
        $BuiltBin = Join-Path $EvidenceRoot 'product-build/x86_64-pc-windows-msvc/release'
        $SmokeBuildArgs = @('--windows-build-bin', $BuiltBin)
        $Archive = Join-Path $PackageDirectory "werkWorker-v$Version-windows-x86_64.zip"
    }
    $PreparationStage = 'archive_verification'
    $Archive = (Resolve-Path -LiteralPath $Archive).Path
    $Result.archive_sha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Prepared -and $Result.archive_sha256 -ne $ArchiveSha256) {
        throw 'Archive digest differs from the expected candidate package.'
    }
    $PreparationStage = 'package_installation'
    $Installation = Join-Path $EvidenceRoot 'installation'
    & $Python (Join-Path $PSScriptRoot 'smoke-install.py') $Archive --retain $Installation @SmokeBuildArgs
    if ($LASTEXITCODE -ne 0) { throw 'Fresh package installation failed.' }
    $InstalledBin = Join-Path $Installation 'bin'
    if ($Prepared) {
        $PreparationStage = 'prepared_manifests'
        $Provision = (Resolve-Path -LiteralPath $SuiteManifest).Path
        $InstalledProvision = (Resolve-Path -LiteralPath $InstalledManifest).Path
        & $Python $Acceptance check-prepared --manifests $Provision $InstalledProvision --installed-runner (Join-Path $InstalledBin 'ww-windows-runner.exe') --receipt (Join-Path $EvidenceRoot 'prepared-inputs.json')
        if ($LASTEXITCODE -ne 0) { throw 'Prepared inputs refused. See prepared-inputs.json.' }
    } else {
    $PreparationStage = 'toolchain_discovery'
    $RustRoot = (& rustc --print sysroot)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve the native Rust sysroot.' }
    if (-not $env:VCToolsInstallDir -or -not $env:WindowsSdkDir -or -not $env:WindowsSDKVersion) {
        throw 'Run in the x64 MSVC developer environment with a Windows SDK.'
    }
    $SdkVersion = $env:WindowsSDKVersion.TrimEnd('\', '/')
    $Sources = @(
        $RustRoot,
        (Join-Path $env:VCToolsInstallDir 'bin/Hostx64/x64'),
        (Join-Path $env:VCToolsInstallDir 'lib/x64'),
        (Join-Path $env:WindowsSdkDir "Lib/$SdkVersion/um/x64"),
        (Join-Path $env:WindowsSdkDir "Lib/$SdkVersion/ucrt/x64")
    )
    foreach ($Source in $Sources) {
        if (-not (Test-Path -LiteralPath $Source -PathType Container)) { throw "Missing explicit toolchain input: $Source" }
    }
    $PreparationStage = 'provisioning_request'
    $Runtime = Join-Path $EvidenceRoot 'runtime'
    $Request = Join-Path $EvidenceRoot 'setup-request.json'
    $SetupRequest = @{
        provisioning_root = $Runtime
        workspace = (Join-Path $EvidenceRoot 'workspace')
        runner_source = (Join-Path $InstalledBin 'ww-windows-runner.exe')
        host_sid = $Identity.User.Value
        toolchain_sources = $Sources
        toolchain_environment = @{
            PATH = '{toolchain0}\bin;{toolchain1}'
            RUSTC = '{toolchain0}\bin\rustc.exe'
            CARGO_HOME = '{temp}\cargo'
            LIB = '{toolchain2};{toolchain3};{toolchain4}'
        }
    }
    if ($InstalledToolchainIndices.Count -gt 0) {
        $SetupRequest.installed_toolchain_indices = $InstalledToolchainIndices
    }
    Write-JsonFile $Request $SetupRequest
    $PreparationStage = 'suite_provisioning'
    & (Join-Path $InstalledBin 'ww-windows-provision.exe') --request $Request
    $Result.suite_setup_exit = $LASTEXITCODE
    if ($Result.suite_setup_exit -ne 0) { throw 'Fresh provisioning from the installed helpers failed.' }
    $Provision = Join-Path $Runtime 'provisioning.json'
    # Use another fresh workspace so the suite retains its crash receipt.
    $InstalledRequest = Get-Content -LiteralPath $Request -Raw | ConvertFrom-Json
    $InstalledRequest.provisioning_root = Join-Path $EvidenceRoot 'installed-runtime'
    $InstalledRequest.workspace = Join-Path $EvidenceRoot 'installed-workspace'
    $InstalledRequestFile = Join-Path $EvidenceRoot 'installed-setup-request.json'
    Write-JsonFile $InstalledRequestFile $InstalledRequest
    $PreparationStage = 'installed_provisioning'
    & (Join-Path $InstalledBin 'ww-windows-provision.exe') --request $InstalledRequestFile
    $Result.installed_setup_exit = $LASTEXITCODE
    if ($Result.installed_setup_exit -ne 0) { throw 'Separate fresh installed-start provisioning failed.' }
    $InstalledProvision = Join-Path $EvidenceRoot 'installed-runtime/provisioning.json'
    }
    $Result.preparation = @{ status = 'PASS' }
    $Result.status = 'FAIL'
    & $Python $Acceptance suite --source $RepoRoot --manifest $Provision --evidence (Join-Path $EvidenceRoot 'suite') --bind-address $BindAddress
    $Result.mandatory_suite_exit = $LASTEXITCODE
    & $Python $Acceptance installed-start --source $RepoRoot --manifest $InstalledProvision --evidence (Join-Path $EvidenceRoot 'installed-start') --installed-bin $InstalledBin --rust-probe $RustProbe
    $Result.installed_start_exit = $LASTEXITCODE
    $SuiteReceipt = Get-Content -LiteralPath (Join-Path $EvidenceRoot 'suite/mandatory-suite-result.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $InstalledReceipt = Get-Content -LiteralPath (Join-Path $EvidenceRoot 'installed-start/installed-start-result.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $Result.same_cargo = $SuiteReceipt.cargo_input.sha256 -cmatch '^[0-9a-f]{64}$' -and
        $SuiteReceipt.cargo_input.sha256 -ceq $InstalledReceipt.cargo_input.sha256
    $Result.gates_passed = $Result.mandatory_suite_exit -eq 0 -and $Result.installed_start_exit -eq 0 -and
        $Result.same_cargo -and
        $SuiteReceipt.passed -is [bool] -and $SuiteReceipt.passed -and
        $InstalledReceipt.passed -is [bool] -and $InstalledReceipt.passed
    if ($Result.gates_passed) {
        if (-not $BuildPackage) {
            # An external archive has no source-to-package attestation here.
            $Result.status = 'GATES_PASSED'
        } else {
            $Result.status = 'PASS'
            $Result.qualified = $true
        }
    }
} catch {
    if ($Result.preparation.status -ne 'PASS') {
        $Result.status = 'INFRASTRUCTURE_BLOCKED'
        $Result.preparation = @{
            status = 'FAIL'
            stage = $PreparationStage
            error_id = $_.FullyQualifiedErrorId
            error = $_.Exception.Message
        }
    } else {
        $Result.error = $_.Exception.Message
    }
    throw
} finally {
    Write-JsonFile $ResultFile $Result
    if (-not $Prepared -and $null -ne $Result.suite_setup_exit) {
        # Qualification created two sandbox accounts with filters; nothing is left behind silently.
        Write-Host 'Remove the provisionings created by this run (dry run first with --dry-run):'
        foreach ($Root in 'runtime', 'installed-runtime') {
            Write-Host ('  ww-windows-provision.exe --deprovision "{0}" --remove-workspace' -f (Join-Path $EvidenceRoot $Root))
        }
    }
}
if (-not $Result.gates_passed) {
    throw "Process-tree qualification failed. Mandatory suite exit $($Result.mandatory_suite_exit), installed offline Cargo acceptance exit $($Result.installed_start_exit). Evidence: $EvidenceRoot"
}
Write-Host "Mandatory native tree suite and freshly installed profile passed. Evidence: $EvidenceRoot"
