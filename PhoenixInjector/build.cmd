@echo off
setlocal
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo csc.exe not found at %CSC%
  exit /b 1
)
"%CSC%" /nologo /target:exe /platform:x64 /optimize+ ^
  /out:"%~dp0PhoenixInjector.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Management.dll ^
  "%~dp0PhoenixInjector.cs"
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
echo Built: %~dp0PhoenixInjector.exe
endlocal
