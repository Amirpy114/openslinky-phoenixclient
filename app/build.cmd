@echo off
setlocal
rem Build SlinkyPhoenix.exe with the overlay DLL and the update baseline embedded as resources.
rem Usage: build.cmd [path\to\phx_overlay.dll] [path\to\out.exe]
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo csc.exe not found at %CSC%
  exit /b 1
)
set "HERE=%~dp0"
set "DLL=%~1"
if "%DLL%"=="" set "DLL=%HERE%..\dist\SlinkyPhoenix\phx_overlay.dll"
if not exist "%DLL%" (
  echo DLL not found: %DLL%
  exit /b 1
)
set "OUT=%~2"
if "%OUT%"=="" set "OUT=%HERE%SlinkyPhoenix.exe"
set "BASELINE=%HERE%..\tools\phoenix_update\baseline.json"
if not exist "%BASELINE%" (
  echo baseline.json not found: %BASELINE%
  exit /b 1
)
set "WATCHDOG=%HERE%..\tools\phoenix_update\watchdog.json"
if not exist "%WATCHDOG%" (
  echo watchdog.json not found: %WATCHDOG%
  exit /b 1
)
set "MAPPINGS=%HERE%..\tools\phoenix_update\mappings.json"
if not exist "%MAPPINGS%" (
  echo mappings.json not found: %MAPPINGS%
  echo Run: python tools\phoenix_update\mappings.py --sync
  exit /b 1
)
"%CSC%" /nologo /target:exe /platform:x64 /optimize+ ^
  /out:"%OUT%" ^
  /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Web.Extensions.dll ^
  /resource:"%DLL%",PHX_OVERLAY_DLL ^
  /resource:"%BASELINE%",PHX_BASELINE_JSON ^
  /resource:"%WATCHDOG%",PHX_WATCHDOG_JSON ^
  /resource:"%MAPPINGS%",PHX_MAPPINGS_JSON ^
  "%HERE%SlinkyPhoenix.cs"
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
echo Built: %OUT%
endlocal
