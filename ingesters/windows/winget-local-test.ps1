# Test a winget install of locally built MSIs before they are published.
#   .\winget-local-test.ps1 [-Version 5.10.3] [-Arch x64|arm64] [-Config my.cfg] [-Uninstall]
# Run from an elevated PowerShell after build.bat (amd64 and/or arm64).  It:
#   1. serves the MSIs from this directory on http://localhost:<Port>
#   2. generates manifests for them with winget.ps1 and runs winget validate
#   3. enables the LocalManifestFiles admin setting and runs winget install --manifest
#   4. optionally uninstalls, then stops the server and restores the setting
# Pass -Url/-Arm64Url to test MSIs already uploaded over https instead of local files.
# -Arch puts only that architecture in the manifest; by default every available MSI is included.
# -Config installs that windows.cfg, the MSI validates it first; without it the default config is written.
param(
	[string]$Version,
	[string]$Url,
	[string]$Arm64Url,
	[ValidateSet('x64', 'arm64')][string]$Arch,
	[string]$Config,
	[switch]$Uninstall,
	[int]$Port = 8731
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'run from an elevated PowerShell: LocalManifestFiles is an admin setting' }
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget is not installed' }

function Invoke-Winget {
	& winget @args
	if ($LASTEXITCODE -ne 0) { throw "winget $($args -join ' ') failed with exit code $LASTEXITCODE" }
}

if (-not $Version) {
	$line = Select-String -Path build.bat -Pattern '^set VERSION=(.+)$' | Select-Object -First 1
	if (-not $line) { throw 'pass -Version, build.bat has no VERSION' }
	$Version = $line.Matches[0].Groups[1].Value.Trim()
}

if ($Config) {
	$Config = (Resolve-Path $Config).Path
}

$server = $null
$work = Join-Path ([IO.Path]::GetTempPath()) "gravwell-winget-test-$Version"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$prevLocal = $null
try {
	if ($Url -or $Arm64Url) {
		if ($Arch -eq 'x64') { $Arm64Url = '' }
		if ($Arch -eq 'arm64') { $Url = '' }
		if (-not $Url -and -not $Arm64Url) { throw "-Arch $Arch needs its URL" }
	} else {
		$names = @{ x64 = "gravwell_windows_$Version.msi"; arm64 = "gravwell_windows_$($Version)_arm64.msi" }
		if ($Arch) {
			if (-not (Test-Path $names[$Arch] -PathType Leaf)) { throw "no $($names[$Arch]) here, run build.bat $(if ($Arch -eq 'x64') { 'amd64' } else { 'arm64' }) first" }
			$msis = @($names[$Arch])
		} else {
			$msis = @($names.x64, $names.arm64) | Where-Object { Test-Path $_ -PathType Leaf }
			if (-not $msis) { throw "no gravwell_windows_$Version*.msi here, run build.bat first" }
		}
		# serves only these files, on loopback only
		$server = Start-Job -ArgumentList $PSScriptRoot, "http://localhost:$Port/", $msis -ScriptBlock {
			param($root, $prefix, $names)
			$l = New-Object Net.HttpListener
			$l.Prefixes.Add($prefix)
			$l.Start()
			while ($true) {
				# wait in short steps so Stop-Job can end the loop
				$wait = $l.GetContextAsync()
				while (-not $wait.Wait(500)) { }
				$ctx = $wait.Result
				$name = [IO.Path]::GetFileName($ctx.Request.Url.LocalPath)
				if ($names -contains $name) {
					$b = [IO.File]::ReadAllBytes((Join-Path $root $name))
					$ctx.Response.ContentType = 'application/octet-stream'
					$ctx.Response.ContentLength64 = $b.Length
					$ctx.Response.OutputStream.Write($b, 0, $b.Length)
				} else {
					$ctx.Response.StatusCode = 404
				}
				$ctx.Response.Close()
			}
		}
		$base = "http://localhost:$Port"
		$Url = if ($msis -contains "gravwell_windows_$Version.msi") { "$base/gravwell_windows_$Version.msi" } else { '' }
		$Arm64Url = if ($msis -contains "gravwell_windows_$($Version)_arm64.msi") { "$base/gravwell_windows_$($Version)_arm64.msi" } else { '' }
		# wait for the listener
		$ready = $false
		for ($i = 0; $i -lt 20 -and -not $ready; $i++) {
			if ($server.State -eq 'Failed') { Receive-Job $server; throw 'MSI server failed to start' }
			try { Invoke-WebRequest -Uri "$base/" -UseBasicParsing | Out-Null; $ready = $true }
			catch { if ($_.Exception.Response) { $ready = $true } else { Start-Sleep -Milliseconds 500 } }
		}
		if (-not $ready) { throw "MSI server did not start on port $Port" }
		Write-Host "Serving $($msis -join ', ') on $base"
	}

	# pass the architectures explicitly: an empty URL can fall back to winget.ps1's public default
	$archs = @(if ($Url) { 'x64' }) + @(if ($Arm64Url) { 'arm64' })
	$dir = & .\winget.ps1 -Version $Version -Url $Url -Arm64Url $Arm64Url -Arch $archs -OutDir $work
	Write-Host "Manifests in $dir"
	Invoke-Winget validate --manifest $dir

	$prevLocal = (winget settings export | ConvertFrom-Json).adminSettings.LocalManifestFiles
	Invoke-Winget settings --enable LocalManifestFiles

	$log = Join-Path $work 'install.log'
	$install = @('install', '--manifest', $dir, '--accept-package-agreements', '--disable-interactivity', '--log', $log)
	# CONFIGFILE makes the MSI validate and copy this file to windows.cfg instead of writing the default
	if ($Config) { $install += @('--override', "/qn CONFIGFILE=`"$Config`"") } else { $install += '--silent' }
	Invoke-Winget @install
	Write-Host "Installer log: $log"

	$svc = Get-Service GravwellWindows -ErrorAction SilentlyContinue
	if (-not $svc) { throw 'installed, but the GravwellWindows service does not exist' }
	Write-Host "GravwellWindows service: $($svc.Status)"
	$cfg = Join-Path $env:ProgramData 'gravwell\windows\windows.cfg'
	Write-Host "windows.cfg present: $(Test-Path $cfg)"

	if ($Uninstall) {
		Invoke-Winget uninstall --manifest $dir --silent --disable-interactivity
		if (Get-Service GravwellWindows -ErrorAction SilentlyContinue) { throw 'uninstalled, but the GravwellWindows service still exists' }
		Write-Host 'Uninstalled'
	}
} finally {
	if ($server) { Stop-Job $server; Remove-Job $server -Force }
	if ($prevLocal -eq $false) { winget settings --disable LocalManifestFiles | Out-Null }
}
