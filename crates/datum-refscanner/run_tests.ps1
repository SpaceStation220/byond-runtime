param(
	# The scanner's recipe catalogs cover Windows 516.1669..=1690; pass a
	# specific build's tools to test against it.
	[string]$DmPath = 'C:\Program Files (x86)\BYOND\bin\dm.exe',
	[string]$DdPath = 'C:\Program Files (x86)\BYOND\bin\dd.exe',
	[string]$CargoPath = 'cargo',
	[string]$CdbPath,
	[switch]$NoDebuggerRerun,
	[switch]$Release,
	[switch]$NoBuild
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 cannot run this script: Invoke-CapturedProcess's stderr
# redirect turns cargo's cached warnings into a terminating NativeCommandError
# under 5.1's `Stop` preference.
if ($PSVersionTable.PSVersion.Major -lt 7) {
	Write-Host "run_tests.ps1 needs PowerShell 7 (pwsh); this is $($PSVersionTable.PSVersion)."
	Write-Host "Re-run it as:  pwsh -NoProfile -File $PSCommandPath"
	exit 1
}

function Format-ExitCode {
	param([int]$ExitCode)

	$hex = '0x{0:X8}' -f $ExitCode
	return "$ExitCode ($hex)"
}

function Write-HarnessError {
	param([string]$Message)

	Write-Error -Message $Message -ErrorAction Continue
}

function Resolve-ToolPath {
	param(
		[string]$Path,
		[string]$Name
	)

	if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
		throw "$Name not found at $Path"
	}

	return (Resolve-Path -LiteralPath $Path).Path
}

function Find-PathOnPath {
	param([string]$Name)

	$found = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue |
	Select-Object -First 1
	if ($found) {
		return $found.Path
	}

	return $null
}

function Find-CdbPath {
	param([string]$PreferredPath)

	$candidates = @()
	if ($PreferredPath) {
		$candidates += $PreferredPath
	}

	$candidates += @(
		(Find-PathOnPath 'cdbX86.exe'),
		(Find-PathOnPath 'cdb.exe'),
		'C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe',
		'C:\Program Files\Windows Kits\10\Debuggers\x86\cdb.exe',
		'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
		'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe'
	)

	foreach ($candidate in $candidates) {
		if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
			return (Resolve-Path -LiteralPath $candidate).Path
		}
	}

	return $null
}

function Resolve-CommandPath {
	param(
		[string]$Path,
		[string]$Name
	)

	if (Test-Path -LiteralPath $Path -PathType Leaf) {
		return (Resolve-Path -LiteralPath $Path).Path
	}

	$found = Find-PathOnPath $Path
	if ($found) {
		return $found
	}

	throw "$Name not found at $Path or on PATH"
}

function Invoke-CapturedProcess {
	param(
		[string]$FilePath,
		[string[]]$Arguments
	)

	$lines = New-Object 'System.Collections.Generic.List[string]'
	& $FilePath @Arguments 2>&1 | ForEach-Object {
		$line = $_.ToString()
		$lines.Add($line)
		Write-Host $line
	}

	return [pscustomobject]@{
		ExitCode = $LASTEXITCODE
		Lines    = $lines.ToArray()
	}
}

function Get-DdCrashEvents {
	param([datetime]$Since)

	try {
		return Get-WinEvent -FilterHashtable @{
			LogName   = 'Application'
			StartTime = $Since
		} -ErrorAction Stop |
		Where-Object {
			$_.Message -match 'dd\.exe' -or
			$_.ProviderName -match 'Windows Error Reporting|Application Error'
		} |
		Select-Object -First 5
	}
 catch {
		Write-Host "Could not read Application event log: $($_.Exception.Message)"
		return @()
	}
}

function Write-DdCrashEvents {
	param([datetime]$Since)

	$events = @(Get-DdCrashEvents -Since $Since)
	if ($events.Count -eq 0) {
		Write-Host "No matching recent Application Error or Windows Error Reporting events found for dd.exe."
		return
	}

	Write-Host "Recent dd.exe crash-related event log entries:"
	foreach ($log_event in $events) {
		Write-Host "[$($log_event.TimeCreated)] $($log_event.ProviderName) event $($log_event.Id)"
		Write-Host $log_event.Message
	}
}

function Invoke-DdCrashAnalysis {
	param(
		[string]$DdPath,
		[string]$CdbPath,
		[switch]$NoDebuggerRerun
	)

	Write-Host "=== dd.exe crash diagnostics ==="
	if ($NoDebuggerRerun) {
		Write-Host "CDB rerun disabled by -NoDebuggerRerun."
		return
	}

	if (!$CdbPath) {
		Write-Host "Automatic !analyze -v requires CDB from Windows Debugging Tools."
		Write-Host "Pass -CdbPath or install Windows Debugging Tools. Checked PATH, Windows Kits, and cdbX86.exe."
		return
	}

	Write-Host "Re-running dd.exe under CDB for WinDbg-style analysis:"
	Write-Host $CdbPath
	$commands = '.symfix; .reload; g; !analyze -v; .ecxr; kb; lm; q'
	$cdbArgs = @(
		'-lines',
		'-y',
		'srv*',
		'-c',
		$commands,
		$DdPath,
		'.\refscanner-test.dmb',
		'-trusted'
	)

	$cdbResult = Invoke-CapturedProcess -FilePath $CdbPath -Arguments $cdbArgs
	Write-Host "CDB exited with $(Format-ExitCode $cdbResult.ExitCode)."
}

function Get-TestResultLine {
	param([string[]]$Lines)

	return $Lines |
	Select-String -Pattern '^REFSCANNER_TEST_RESULT: ' |
	Select-Object -Last 1
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$buildProfile = if ($Release) { 'release' } else { 'debug' }
$targetDllPath = Join-Path $repoRoot "target\i686-pc-windows-msvc\$buildProfile\datum_refscanner.dll"

$dm = Resolve-ToolPath -Path $DmPath -Name 'dm.exe'
$dd = Resolve-ToolPath -Path $DdPath -Name 'dd.exe'
$cargo = Resolve-CommandPath -Path $CargoPath -Name 'cargo'
$cdb = Find-CdbPath -PreferredPath $CdbPath
$oldRefscannerDll = $env:REFSCANNER_DLL

if (!$NoBuild) {
	[string[]]$buildArgs = @('build', '-p', 'datum-refscanner')
	if ($Release) {
		$buildArgs += '--release'
	}

	Write-Host "=== Building datum-refscanner ($buildProfile) ==="
	Push-Location $PSScriptRoot
	try {
		$buildResult = Invoke-CapturedProcess -FilePath $cargo -Arguments $buildArgs
	} finally {
		Pop-Location
	}
	if ($buildResult.ExitCode -ne 0) {
		Write-HarnessError "cargo build failed with $(Format-ExitCode $buildResult.ExitCode), aborting"
		exit $buildResult.ExitCode
	}
}

if (!(Test-Path -LiteralPath $targetDllPath -PathType Leaf)) {
	Write-HarnessError "expected DLL was not found at $targetDllPath (pass -Release to match a release build, or drop -NoBuild)"
	exit 1
}

$env:REFSCANNER_DLL = (Resolve-Path -LiteralPath $targetDllPath).Path
Write-Host "Testing DLL: $env:REFSCANNER_DLL"

Push-Location (Join-Path $PSScriptRoot 'test')
try {
	$compileResult = Invoke-CapturedProcess -FilePath $dm -Arguments @('.\refscanner-test.dme')
	if ($compileResult.ExitCode -ne 0) {
		Write-HarnessError "dm.exe failed with $(Format-ExitCode $compileResult.ExitCode), aborting"
		exit $compileResult.ExitCode
	}

	$ddStart = Get-Date
	$ddResult = Invoke-CapturedProcess -FilePath $dd -Arguments @('.\refscanner-test.dmb', '-trusted', '-invisible')
	$resultLine = Get-TestResultLine -Lines $ddResult.Lines

	if ($ddResult.ExitCode -ne 0) {
		Write-Host "dd.exe exited with $(Format-ExitCode $ddResult.ExitCode)."
		Write-DdCrashEvents -Since $ddStart
		Invoke-DdCrashAnalysis -DdPath $dd -CdbPath $cdb -NoDebuggerRerun:$NoDebuggerRerun
		exit $ddResult.ExitCode
	}

	if (!$resultLine) {
		Write-Host "dd.exe exited cleanly, but no REFSCANNER_TEST_RESULT line was found."
		Write-DdCrashEvents -Since $ddStart
		Invoke-DdCrashAnalysis -DdPath $dd -CdbPath $cdb -NoDebuggerRerun:$NoDebuggerRerun
		exit 1
	}

	$resultText = $resultLine.Line
	if ($resultText -eq 'REFSCANNER_TEST_RESULT: PASS') {
		exit 0
	}

	$failMatch = [regex]::Match($resultText, '^REFSCANNER_TEST_RESULT: FAIL ([0-9]+)$')
	if ($failMatch.Success) {
		Write-HarnessError "DM tests failed: $($failMatch.Groups[1].Value) failure(s)"
		exit 1
	}

	Write-HarnessError "Unrecognized test result line: $resultText"
	exit 1
}
finally {
	Pop-Location
	$env:REFSCANNER_DLL = $oldRefscannerDll
}
