@echo off
setlocal
cd /d "%~dp0"
title SECURAX - Autonomous AI Security Analyst

where node >nul 2>&1
if errorlevel 1 (
  echo [SECURAX] Node.js v22+ is required but was not found in PATH.
  echo Download from https://nodejs.org/ and run this launcher again.
  pause
  exit /b 1
)

node "%~dp0start-securax.mjs" %*
if errorlevel 1 (
  echo.
  echo [SECURAX] Startup encountered an error. Review output above.
  pause
  exit /b 1
)
