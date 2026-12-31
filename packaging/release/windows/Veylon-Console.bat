@echo off
rem Opens a command prompt with veylon-node, veylon-wallet and veylon-miner ready to use.
set "PATH=%~dp0;%PATH%"
cd /d "%~dp0"
title Veylon Console
echo Veylon console - commands: veylon-node, veylon-wallet, veylon-miner  (add --help)
echo Node folder: %LOCALAPPDATA%\Veylon\mainnet     API: http://127.0.0.1:9545
echo Examples:
echo   veylon-node status --rpc 127.0.0.1:9545
echo   veylon-wallet --wallet "%LOCALAPPDATA%\Veylon\my-wallet.json" new       (only if you want a new wallet)
echo   veylon-wallet --wallet "%LOCALAPPDATA%\Veylon\my-wallet.json" balance
echo   veylon-miner --url http://127.0.0.1:9545 --address vey1... --threads 2
cmd /k
