@echo off
rem Veylon launcher (Windows). Usage: veylon-launch.cmd wallet|node|miner
rem First run sets up the node in %LOCALAPPDATA%\Veylon\mainnet, then starts it and opens the app in your browser.
setlocal
set "APP=%~dp0"
set "DATA=%LOCALAPPDATA%\Veylon\mainnet"
set "RPC=127.0.0.1:9545"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=wallet"
title Veylon %MODE%
echo ================================================================
echo   Veylon  -  Mainnet v2.0.0 (coins can have real value)
echo ================================================================
if not exist "%APP%veylon-node.exe" (
  echo ERROR: veylon-node.exe not found next to this file.
  echo Extract the whole ZIP first ^(right-click - Extract All^), then run this file from the extracted folder.
  goto fail
)
if not exist "%DATA%\node.toml" (
  echo First run: setting up your node in %DATA% ...
  "%APP%veylon-node.exe" init --network mainnet --yes --dir "%DATA%" --rpc %RPC% --web-root "%APP%web" > "%TEMP%\veylon-init.log" 2>&1
  if errorlevel 1 (
    type "%TEMP%\veylon-init.log"
    echo ERROR: node setup failed.
    goto fail
  )
  echo Node folder ready.
)
"%APP%veylon-node.exe" status --rpc %RPC% >nul 2>&1
if not errorlevel 1 goto up
echo Starting Veylon Node in a separate window ^(keep it open; close it to stop the node^)...
start "Veylon Node - keep this window open" /min "%APP%veylon-node.exe" start --dir "%DATA%"
set /a N=0
:wait
set /a N+=1
"%APP%veylon-node.exe" status --rpc %RPC% >nul 2>&1
if not errorlevel 1 goto up
if %N% GEQ 90 goto nostart
ping -n 2 127.0.0.1 >nul
goto wait
:up
set "URL=http://%RPC%/"
if /i "%MODE%"=="wallet" set "URL=http://%RPC%/wallet/"
if /i "%MODE%"=="miner" set "URL=http://%RPC%/app.html?mine=1"
echo Veylon Node is running. Opening %URL%
start "" "%URL%"
echo You can close this window. The node keeps running in the "Veylon Node" window.
ping -n 6 127.0.0.1 >nul
exit /b 0
:nostart
echo ERROR: the node did not answer within 90 seconds.
echo Look at the "Veylon Node" window for the reason ^(for example: port 9545 already in use^).
:fail
echo.
pause
exit /b 1
