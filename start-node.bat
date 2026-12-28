@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title NodeSignal - Bitcoin node

REM ===================================================================
REM  Manual launcher, from a copy of the source. Most people should use
REM  NodeSignal-Setup-windows-x64.exe instead (see WindowsInstallGuide.txt),
REM  which needs no Node.js install and starts NodeSignal at sign-in.
REM
REM  For a Windows machine that RUNS A BITCOIN NODE (Core or Knots),
REM  including a PRUNED node. Reads your node over RPC and shows its
REM  real peers on the map. NodeSignal requires a Bitcoin node.
REM
REM  Pruned nodes are fully supported: NodeSignal only calls
REM  getpeerinfo, getnetworkinfo and getblockchaininfo. None of those
REM  need historical block data.
REM
REM  NO npm install. Node.js is the only prerequisite. Run it from the
REM  repository folder: the program files are listed in
REM  packaging\files.json and checked below.
REM ===================================================================

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo   Node.js not found on PATH.
  echo   1. Install the LTS build from https://nodejs.org
  echo      ^(leave "Add to PATH" ticked^)
  echo   2. CLOSE this window completely and open a NEW one.
  echo.
  pause
  exit /b 1
)
for /f "tokens=*" %%v in ('node --version') do set NODEVER=%%v
echo   Node.js !NODEVER! found.

set MISSING=
for /f "tokens=*" %%m in ('node setup-core.js --check-files . 2^>^&1') do set MISSING=%%m
if not "!MISSING!"=="" (
  echo.
  echo   Missing file^(s^): !MISSING!
  echo   Folder: %cd%
  echo   Run this from a complete copy of the repository.
  echo.
  pause
  exit /b 1
)

REM With a config, its name and ports count; a name given here wins for this run.
set NICK=%~1
set NICKARG=
if not "!NICK!"=="" set NICKARG=--nick "!NICK!"
if "!NICK!"=="" set NICK=%COMPUTERNAME%

echo.
echo   ==============================================================
if exist nodesignal-config.json (
  echo    NodeSignal starting with nodesignal-config.json
) else (
  echo    NodeSignal starting as: !NICK!
  echo    Interface:  http://localhost:8789
)
echo   ==============================================================
echo.
echo   RPC: NodeSignal logs in to your node as its own user, never with
echo   the cookie file. Run install-windows.bat once: it adds an rpcauth
echo   line and an rpcwhitelist line to bitcoin.conf and keeps the password
echo   in nodesignal-config.json, locked to your account. Restart the node
echo   after that so it reads the new lines.
echo.
echo   If Windows Firewall prompts, ALLOW it so peers can reach the peer port.
echo.

if exist nodesignal-config.json (
  node nodesignald.js --config nodesignal-config.json !NICKARG!
) else (
  echo   No nodesignal-config.json yet, so the node map stays empty until
  echo   you run install-windows.bat.
  echo.
  node nodesignald.js --nick "!NICK!" --web-port 8789 --peer-port 8788
)

echo.
echo   Daemon stopped. If it exited immediately, the message above is the reason.
pause
