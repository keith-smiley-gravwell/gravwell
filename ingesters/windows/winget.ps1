# Generate winget manifests for the Gravwell Windows ingester MSI.
#   .\winget.ps1 -Version 5.10.3 [-Url <x64 msi url>] [-Arm64Url <arm64 msi url>] [-OutDir manifests]
# Both MSIs are downloaded so the hashes match what winget users will get.
# Windows only: the ProductCode is read from the MSI through the Windows Installer COM API.
param(
	[Parameter(Mandatory = $true)][string]$Version,
	[string]$Url = "https://update.gravwell.io/archive/$Version/installers/gravwell_windows_$Version.msi",
	[string]$Arm64Url = "https://update.gravwell.io/archive/$Version/installers/gravwell_windows_$($Version)_arm64.msi",
	[string]$OutDir = "manifests"
)
$ErrorActionPreference = 'Stop'

$id = 'Gravwell.WindowsIngester'
$schema = '1.6.0'
$upgradeCode = '{8BACA3CE-76C4-48CA-B4E3-B129A0BCFCB7}' # must match product.wxs

function Get-MsiProperty($path, $name) {
	$wi = New-Object -ComObject WindowsInstaller.Installer
	$db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($path, 0))
	$view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='$name'"))
	$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
	$rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
	if ($null -eq $rec) { throw "MSI has no $name property" }
	$val = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, 1)
	$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
	return $val
}

$installers = foreach ($arch in @(@('x64', $Url), @('arm64', $Arm64Url))) {
	$u = $arch[1]
	if (-not $u.StartsWith('https://')) { throw "installer URL must be https: $u" }
	$msi = Join-Path ([IO.Path]::GetTempPath()) "gravwell_windows_$($Version)_$($arch[0]).msi"
	Invoke-WebRequest -Uri $u -OutFile $msi -UseBasicParsing
	$sha = (Get-FileHash -Algorithm SHA256 $msi).Hash
	# each build gets its own ProductCode
	$productCode = Get-MsiProperty $msi 'ProductCode'
	$msiVersion = Get-MsiProperty $msi 'ProductVersion'
	# winget matches installed versions against ProductVersion
	if ($msiVersion -ne $Version) { throw "$($arch[0]) MSI ProductVersion $msiVersion does not match -Version $Version" }
	Remove-Item $msi
@"
- Architecture: $($arch[0])
  InstallerUrl: $u
  InstallerSha256: $sha
  ProductCode: '$productCode'
  AppsAndFeaturesEntries:
  - UpgradeCode: '$upgradeCode'
"@
}

$dir = Join-Path $OutDir "g/Gravwell/WindowsIngester/$Version"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

function Write-Manifest($name, $type, $body) {
	$text = "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$type.$schema.schema.json`n" + $body.Trim() + "`n"
	# winget-pkgs requires UTF-8 without a BOM
	[IO.File]::WriteAllText((Join-Path $dir $name), $text, (New-Object Text.UTF8Encoding $false))
}

Write-Manifest "$id.yaml" 'version' @"
PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $schema
"@

Write-Manifest "$id.installer.yaml" 'installer' @"
PackageIdentifier: $id
PackageVersion: $Version
InstallerType: wix
Scope: machine
InstallModes:
- interactive
- silent
- silentWithProgress
UpgradeBehavior: install
Installers:
$($installers -join "`n")
ManifestType: installer
ManifestVersion: $schema
"@

Write-Manifest "$id.locale.en-US.yaml" 'defaultLocale' @"
PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: Gravwell Inc
PublisherUrl: https://www.gravwell.io
PackageName: Gravwell Windows Ingester
PackageUrl: https://github.com/gravwell/gravwell/tree/main/ingesters/windows
License: BSD-2-Clause
LicenseUrl: https://github.com/gravwell/gravwell/blob/main/LICENSE
ShortDescription: Collects Windows Event Log channels, files and ETW sessions and sends them to Gravwell.
Moniker: gravwell-windows
Tags:
- etw
- eventlog
- gravwell
- logs
- siem
ManifestType: defaultLocale
ManifestVersion: $schema
"@

Write-Output $dir
