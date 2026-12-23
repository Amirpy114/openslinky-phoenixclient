SlinkyPhoenix.exe (OpenSlinky standalone app)
============================================

SlinkyPhoenix.exe is a single-file launcher/injector for Phoenix 1.8.9. The
overlay DLL is embedded inside the exe as a resource, so no external DLL is
needed next to it.

What it does
------------
1. Finds a running Phoenix 1.8.9 game process, or starts Phoenix directly
   from the PhoenixLauncher resolved.json, or falls back to Phoenix Launcher.
2. Waits for the game window.
3. Extracts the embedded DLL to %TEMP% (neutral file name, default
   phx_overlay.dll) and injects it with LoadLibraryW.
4. Prints only "injecting...." on the console. No log files are written.

Usage
-----
Double-click SlinkyPhoenix.exe and wait for the game to open. The menu key in
game is RIGHT SHIFT (inside a world).

If Phoenix has been updated and the auto-update pipeline wrote a different
DLL name to overlay_name.txt next to the exe, that name is used for the
temporary extraction file.

Rebuild
-------
  build.cmd [path\to\phx_overlay.dll]

Uses the built-in .NET Framework 4.x csc.exe (no Visual Studio required). The
default DLL path is ..\dist\SlinkyPhoenix\phx_overlay.dll.
