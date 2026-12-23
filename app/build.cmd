@echo off
setlocal
rem Build SlinkyPhoenix.exe with the overlay DLL embedded as a resource.
rem Usage: build.cmd [path\to\phx_overlay.dll]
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
"%CSC%" /nologo /target:exe /platform:x64 /optimize+ ^
  /out:"%HERE%SlinkyPhoenix.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Web.Extensions.dll ^
  /resource:"%DLL%",PHX_OVERLAY_DLL ^
  "%HERE%SlinkyPhoenix.cs"
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
echo Built: %HERE%SlinkyPhoenix.exe
endlocal
