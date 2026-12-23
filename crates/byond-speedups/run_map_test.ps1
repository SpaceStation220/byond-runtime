# Runs test/map on WSL's DreamDaemon (run_map_test.sh) and joins it with one
# hidden DreamSeeker client from seeker-ctl. For two clients, pass -Clients 2
# and join the second one by hand while the world says it is waiting: two
# seeker-ctl clients log in with the same key and kick each other.
# Needs pwsh 7, the BYOND pager running, and $env:SEEKER_CTL pointing at a
# seeker-ctl.exe (a private tool, not in this repo).
param(
	[ValidateSet('on', 'check', 'off')][string]$Mode = 'check',
	[int]$Clients = 1,
	[int]$Port = 53727
)

$ErrorActionPreference = 'Stop'
$ctl = $env:SEEKER_CTL
if (-not $ctl -or -not (Test-Path $ctl)) { throw "set SEEKER_CTL to the path of seeker-ctl.exe" }
$session = 'speedups-map'

$script = (wsl -e wslpath -a ($PSScriptRoot -replace '\\', '/')).Trim() + '/run_map_test.sh'
wsl -e bash -lc 'rm -f "${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-map/dd.log"'
$hostJob = Start-Job { wsl -e bash -lc "unset RUSTFLAGS; bash $using:script $using:Mode $using:Port $using:Clients" }
function LogHas([string]$line) {
	[bool](wsl -e bash -lc ("grep -q '$line' " + '"${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-map/dd.log" 2>/dev/null && echo yes'))
}
try {
	for ($i = 0; -not (LogHas 'MAP_TEST waiting'); $i++) {
		if ($i -ge 600 -or $hostJob.State -ne 'Running') { throw "the world never said it was waiting" }
		Start-Sleep -Milliseconds 500
	}
	& $ctl start --url "byond://127.0.0.1:$Port" --name $session
	if ($LASTEXITCODE -ne 0) { throw "seeker-ctl start exited $LASTEXITCODE" }
	Wait-Job $hostJob -Timeout 330 | Out-Null
}
finally {
	& $ctl stop --name $session
}
Receive-Job $hostJob
$passed = LogHas 'MAP_TEST_RESULT: PASS'
Remove-Job $hostJob -Force
if (-not $passed) { exit 1 }
