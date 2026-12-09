<#
.SYNOPSIS
    Locks the EndpointLens pendrive so nobody can add or change files on it.

.DESCRIPTION
    Keep this script on your own computer, NOT on the pendrive.

    1. Checks the drive is a USB pendrive (never touches the computer's own disk).
    2. Checks the pendrive holds ONLY EndpointLens.exe and appsettings.json.
       If anything else is there (for example autorun.inf or another .exe), it stops and lists it.
    3. Shows the SHA-256 fingerprints of both files, so you can check later that nobody swapped them.
    4. Locks the pendrive:
       - marks both files read-only;
       - on an NTFS pendrive, lets everyone read and run the files, but not write
         (these permissions are stored on the pendrive itself, so they apply on every PC);
       - sets the whole pendrive to read-only in Windows.

    To update the files later, run Unlock-Pendrive.ps1, copy the new files, then run this script again.

.EXAMPLE
    .\Lock-Pendrive.ps1 -DriveLetter E
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:?$')][string]$DriveLetter,
    [switch]$Unlock
)
$ErrorActionPreference = 'Stop'

$allowed = @('EndpointLens.exe', 'appsettings.json')
$ignored = @('System Volume Information', '$RECYCLE.BIN')   # created by Windows itself
$letter = $DriveLetter.Substring(0, 1).ToUpperInvariant()
$root = "${letter}:\"

# --- Safety: only ever touch a USB pendrive ---------------------------------------------
$partition = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue
if (-not $partition) { throw "Drive ${letter}: was not found. Plug in the pendrive and check its letter in File Explorer." }
$disk = $partition | Get-Disk
if ($disk.BusType -ne 'USB') {
    throw "Drive ${letter}: is not a USB pendrive (it is $($disk.BusType): $($disk.FriendlyName)). Nothing was changed."
}
if ($disk.IsSystem -or $disk.IsBoot) { throw "Drive ${letter}: holds Windows. Nothing was changed." }
$volume = Get-Volume -DriveLetter $letter
Write-Host "Pendrive ${letter}:  $($disk.FriendlyName), $([math]::Round($disk.Size / 1GB, 1)) GB, $($volume.FileSystem)"

function Test-Writable {
    $probe = Join-Path $root ('.write-test-' + [guid]::NewGuid().ToString('N'))
    try { [IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force; return $true }
    catch { return $false }
}

$everyone = '*S-1-1-0'        # Everyone
$admins   = '*S-1-5-32-544'   # Administrators
$system   = '*S-1-5-18'       # SYSTEM

# --- Unlock ----------------------------------------------------------------------------
if ($Unlock) {
    Set-Disk -Number $disk.Number -IsReadOnly $false
    Update-Disk -Number $disk.Number
    Start-Sleep -Seconds 2
    if ($volume.FileSystem -eq 'NTFS') {
        icacls $root /grant:r "${everyone}:(OI)(CI)F" /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not restore the pendrive permissions.' }
        icacls "${root}*" /reset /T /C /Q | Out-Null
    }
    Get-ChildItem -LiteralPath $root -Force -File | ForEach-Object { $_.IsReadOnly = $false }
    if (Test-Writable) { Write-Host "`nUnlocked. Copy the new files, then run Lock-Pendrive.ps1 again." -ForegroundColor Green }
    else { Write-Warning 'Still read-only. Unplug the pendrive, plug it back in, and run Unlock-Pendrive.ps1 again.' }
    return
}

# --- Check the contents: only the two EndpointLens files ------------------------------
$unexpected = @(Get-ChildItem -LiteralPath $root -Force |
    Where-Object { $ignored -notcontains $_.Name } |
    Where-Object { $_.PSIsContainer -or $allowed -notcontains $_.Name })
if ($unexpected.Count -gt 0) {
    Write-Host "`nThe pendrive has files that do not belong there:" -ForegroundColor Red
    $unexpected | ForEach-Object { Write-Host ("  " + $_.FullName + $(if ($_.PSIsContainer) { '  (folder)' })) -ForegroundColor Red }
    throw 'Not locked. Delete the files above (do not open them), then run this script again.'
}
foreach ($name in $allowed) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $name))) { throw "Not locked. $name is missing from the pendrive." }
}

# --- Fingerprints ------------------------------------------------------------------------
Write-Host "`nSHA-256 fingerprints (save these; if they ever change, the file was replaced):"
foreach ($name in $allowed) {
    $hash = (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash
    Write-Host "  $name  $hash"
}

# --- Lock --------------------------------------------------------------------------------
foreach ($name in $allowed) { (Get-Item -LiteralPath (Join-Path $root $name) -Force).IsReadOnly = $true }

if ($volume.FileSystem -eq 'NTFS') {
    # Everyone may read and run; only an elevated administrator may change anything.
    icacls $root /inheritance:r /grant:r "${everyone}:(OI)(CI)RX" "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the pendrive permissions.' }
    icacls "${root}*" /reset /C /Q | Out-Null
    Write-Host "`nNTFS permissions set: everyone can read and run, nobody can add files without admin rights."
}
else {
    Write-Host "`nNote: this pendrive is $($volume.FileSystem), which cannot store permissions." -ForegroundColor Yellow
    Write-Host 'For a lock that works on every PC, format it as NTFS (this erases it), copy the two files back, and run this script again.' -ForegroundColor Yellow
}

Set-Disk -Number $disk.Number -IsReadOnly $true
Update-Disk -Number $disk.Number
Start-Sleep -Seconds 2

if (Test-Writable) {
    Write-Warning 'This pendrive ignores the Windows read-only setting. The file read-only marks (and NTFS permissions, if NTFS) still apply. A pendrive with a physical write-protect switch is the strongest option.'
}
else {
    Write-Host "`nLocked. The pendrive is read-only." -ForegroundColor Green
}
