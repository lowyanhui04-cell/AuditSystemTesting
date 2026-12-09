<#
.SYNOPSIS
    Unlocks the EndpointLens pendrive so you can copy a new EndpointLens.exe or appsettings.json.
    Keep this script on your own computer, NOT on the pendrive. Lock it again afterwards with Lock-Pendrive.ps1.

.EXAMPLE
    .\Unlock-Pendrive.ps1 -DriveLetter E
#>
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:?$')][string]$DriveLetter)
& (Join-Path $PSScriptRoot 'Lock-Pendrive.ps1') -DriveLetter $DriveLetter -Unlock
