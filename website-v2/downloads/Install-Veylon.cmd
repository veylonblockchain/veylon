:; t=$(mktemp) && { [ -f "$0" ] && sed '1,/^#=S[H]=#$/d;/^#=P[S]=#$/,$d' "$0" > "$t" || curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh > "$t"; } && sh "$t" "$@"; r=$?; rm -f "$t"; exit $r
@set "VEYLON_ARGS=%*" & powershell -NoProfile -ExecutionPolicy Bypass -Command "$f=[IO.File]::ReadAllText('%~f0'); $a=$f.IndexOf('#=P'+'S=#'); Invoke-Expression $f.Substring($a)"
@set "RC=%errorlevel%"
@echo %cmdcmdline% | find /i "%~nx0" >nul && pause
@exit /b %RC%
#=SH=#
# Veylon: ONE file that installs everything, on Linux and on Windows.
#   Windows : double-click Install-Veylon.cmd (or run it in a terminal).
#   Linux   : sudo sh Install-Veylon.cmd            (node as a service that starts at boot)
#             sudo sh Install-Veylon.cmd --mine     (node and miner)
#   Options : --mine  --no-start  --address vey1...  --uninstall
# Safe to run again: it upgrades the programs and keeps your data (wallet and chain).
set -eu

BASE="${VEYLON_BASE_URL:-https://github.com/aegisai-sol/veylon-site/releases/latest/download}"
DIR="${VEYLON_DIR:-/opt/veylon}"
MINE=0; START=1; UNINSTALL=0; ADDR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mine) MINE=1 ;;
    --no-start) START=0 ;;
    --uninstall) UNINSTALL=1 ;;
    --address) shift; ADDR="${1:-}" ;;
    -h|--help) echo "options: --mine  --no-start  --address vey1...  --uninstall"; exit 0 ;;
    *) echo "unknown option: $1 (use --mine, --no-start, --address vey1..., --uninstall)" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '%s\n' "[veylon] $*"; }
die() { printf '%s\n' "[veylon] ERROR: $*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "this part is for Linux. On macOS use the download page."
[ "$(id -u)" = 0 ] || die "run it as root: sudo sh Install-Veylon.cmd"

if [ "$UNINSTALL" = 1 ]; then
  systemctl disable --now veylon 2>/dev/null || true
  rm -f /etc/systemd/system/veylon.service /usr/local/bin/veylon-console /usr/local/bin/veylon-node /usr/local/bin/veylon-miner /usr/local/bin/veylon-wallet
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$DIR"
  say "removed the service and the programs. Your wallet and chain data were NOT deleted (they are in the home folder of the user that ran the service)."
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) FILE=veylon-linux-x86_64.tar.gz ;;
  aarch64|arm64) FILE=veylon-linux-aarch64.tar.gz ;;
  *) die "unsupported processor $(uname -m). Needed: x86_64 or 64-bit ARM (aarch64). 32-bit ARM is not built." ;;
esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required for the service. You can still run it in front: ./veylon-console run"

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    say "installing curl, tar and ca-certificates ..."
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl tar coreutils ca-certificates
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q curl tar coreutils ca-certificates
  elif command -v yum >/dev/null 2>&1; then yum install -y -q curl tar coreutils ca-certificates
  else die "curl, tar and sha256sum are required."; fi
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT INT TERM
say "downloading $FILE ..."
curl -fL --retry 3 -m 900 -o "$TMP/$FILE" "$BASE/$FILE" || die "download failed: $BASE/$FILE"
curl -fsSL --retry 3 -m 60 -o "$TMP/SHA256SUMS.txt" "$BASE/SHA256SUMS.txt" || die "download failed: $BASE/SHA256SUMS.txt"
WANT="$(awk -v f="$FILE" '{ n=$2; sub(/^\*/, "", n); if (n == f) print tolower($1) }' "$TMP/SHA256SUMS.txt" | head -n 1)"
[ -n "$WANT" ] || die "SHA256SUMS.txt has no entry for $FILE. Stopped."
HAVE="$(sha256sum "$TMP/$FILE" | awk '{print tolower($1)}')"
[ "$WANT" = "$HAVE" ] || die "the download does not match its SHA-256 (wanted $WANT, got $HAVE). Stopped, nothing installed."
say "SHA-256 OK"

if systemctl is-active --quiet veylon 2>/dev/null; then say "stopping the running service for the upgrade ..."; systemctl stop veylon || true; fi
mkdir -p "$DIR"
tar -xzf "$TMP/$FILE" -C "$DIR"
chmod 755 "$DIR"/veylon-*
for p in veylon-console veylon-node veylon-miner veylon-wallet; do [ -x "$DIR/$p" ] && ln -sf "$DIR/$p" "/usr/local/bin/$p"; done
say "installed in $DIR ($("$DIR/veylon-node" --version 2>/dev/null | head -n 1))"

# menu entry and icon for the person who ran sudo (only where the window program exists and there is a screen)
if [ -x "$DIR/veylon-app" ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  su - "$SUDO_USER" -c "$DIR/veylon-console install" >/dev/null 2>&1 && say "menu shortcut created for $SUDO_USER" || true
fi

if [ -n "$ADDR" ]; then "$DIR/veylon-console" address "$ADDR" || die "the mining address was refused: $ADDR"; fi

if [ "$START" = 0 ]; then
  say "not started (--no-start). Start later: veylon-console service"; exit 0
fi
if [ "$MINE" = 1 ]; then "$DIR/veylon-console" service --mine; else "$DIR/veylon-console" service; fi
sleep 5
if systemctl is-active --quiet veylon 2>/dev/null; then
  say "the service 'veylon' is running and starts after every reboot. Check: veylon-console status   Logs: journalctl -u veylon -f"
  M=OFF; if [ "$MINE" = 1 ]; then M=ON; [ -n "$ADDR" ] || "$DIR/veylon-console" address 2>/dev/null | grep -q vey1 || M="WAITS for your wallet: sudo veylon-console address vey1... (no wallet is made for you)"; fi
  say "mining: $M   (change: sudo veylon-console service [--mine] and sudo systemctl restart veylon)"
else
  die "the service did not start. See: journalctl -u veylon -n 50"
fi
exit 0
#=PS=#
# ---- Windows part (PowerShell). Nothing here needs administrator rights: everything goes to your user folder.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'
$a = @(); if ($env:VEYLON_ARGS) { $a = @($env:VEYLON_ARGS -split '\s+' | Where-Object { $_ }) }
$Mine = $a -contains '--mine'; $NoStart = $a -contains '--no-start'; $Uninstall = $a -contains '--uninstall'
$Addr = ''; $i = [array]::IndexOf($a, '--address'); if ($i -ge 0 -and $i + 1 -lt $a.Count) { $Addr = $a[$i + 1] }
$Base = if ($env:VEYLON_BASE_URL) { $env:VEYLON_BASE_URL } else { 'https://github.com/aegisai-sol/veylon-site/releases/latest/download' }
$Dst = Join-Path $env:LOCALAPPDATA 'Veylon\app'
function Say($m) { Write-Host "[veylon] $m" }
function Stop-Veylon {
  Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'veylon-*' -and $_.Path -and $_.Path.StartsWith($Dst, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { try { $_.Kill(); $_.WaitForExit(5000) | Out-Null } catch {} }
}
try {
  if ($Uninstall) {
    Stop-Veylon
    schtasks.exe /Delete /TN Veylon /F 2>$null | Out-Null
    reg.exe delete 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Veylon /f 2>$null | Out-Null
    foreach ($d in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) { Get-ChildItem $d -Filter 'Veylon*.lnk' -ErrorAction SilentlyContinue | Remove-Item -Force }
    if (Test-Path $Dst) { Remove-Item $Dst -Recurse -Force }
    Say 'removed the programs, the shortcuts, the auto start and the task. Your wallet and chain data were NOT deleted (folder %LOCALAPPDATA%\Veylon).'
    exit 0
  }
  if (-not [Environment]::Is64BitOperatingSystem) { throw 'Windows 64-bit is required.' }
  $T = Join-Path $env:TEMP ('veylon-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $T | Out-Null
  $File = 'veylon-windows-x86_64.zip'
  Say "downloading $File ..."
  Invoke-WebRequest "$Base/$File" -OutFile "$T\$File" -UseBasicParsing
  Invoke-WebRequest "$Base/SHA256SUMS.txt" -OutFile "$T\SHA256SUMS.txt" -UseBasicParsing
  $want = ''
  foreach ($l in Get-Content "$T\SHA256SUMS.txt") { $p = $l -split '\s+'; if ($p.Count -ge 2 -and $p[1].TrimStart('*') -eq $File) { $want = $p[0].ToLower(); break } }
  if (-not $want) { throw "SHA256SUMS.txt has no entry for $File. Stopped." }
  $have = (Get-FileHash "$T\$File" -Algorithm SHA256).Hash.ToLower()
  if ($want -ne $have) { throw "the download does not match its SHA-256 (wanted $want, got $have). Stopped, nothing installed." }
  Say 'SHA-256 OK'
  Expand-Archive "$T\$File" -DestinationPath "$T\x" -Force
  Stop-Veylon
  & "$T\x\veylon-console.exe" install
  if ($LASTEXITCODE -ne 0) { throw 'veylon-console install failed (is a Veylon program still running? close it and run this file again)' }
  # make veylon-console / veylon-wallet work in every new terminal
  $up = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not $up) { $up = '' }
  if (($up -split ';') -notcontains $Dst) { [Environment]::SetEnvironmentVariable('Path', ($up.TrimEnd(';') + ';' + $Dst).TrimStart(';'), 'User') }
  $con = Join-Path $Dst 'veylon-console.exe'
  if ($Addr) { & $con address $Addr; if ($LASTEXITCODE -ne 0) { throw "the mining address was refused: $Addr" } }
  if ($Mine) { & $con service --mine } else { & $con autostart on }
  Say "installed in $Dst. Shortcuts with the Veylon icon are on the Desktop and in the Start menu. It starts when you sign in. Mining: $(if (-not $Mine) { 'OFF' } elseif ((& $con address 2>$null | Out-String) -match 'vey1[0-9a-z]{40}') { 'ON' } else { 'WAITS until you create or restore your wallet in the app (no wallet is made for you)' })"
  if (-not $NoStart) {
    if ($Mine) { schtasks.exe /Run /TN Veylon 2>$null | Out-Null } else { Start-Process -WindowStyle Hidden $con -ArgumentList 'background' }
    $app = Join-Path $Dst 'veylon-app.exe'
    if (Test-Path $app) { Start-Process $app; Say 'the Veylon window is opening.' }
  }
  Remove-Item $T -Recurse -Force -ErrorAction SilentlyContinue
  Say 'done. Check: veylon-console status   Remove everything: Install-Veylon.cmd --uninstall'
} catch {
  Write-Host "[veylon] ERROR: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
