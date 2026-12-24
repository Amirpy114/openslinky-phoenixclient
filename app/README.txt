SlinkyPhoenix.exe (OpenSlinky standalone app)
============================================

SlinkyPhoenix.exe is a single-file launcher/injector for Phoenix 1.8.9. The
overlay DLL, the Phoenix update baseline (baseline.json) and the current
watchdog rules (watchdog.json) are embedded inside the exe as resources, so no
external DLL is needed next to it.

What it does
------------
1. Before touching the game it checks the installed Phoenix client.jar SHA-256
   against the baseline embedded in the exe. If Phoenix was updated, it runs the
   local update pipeline (tools/phoenix_update/update.py):
     - re-extracts the watchdog rules from the new jar,
     - remaps classes/methods/fields and rewrites the loader/hook/bridge sources,
     - updates the sanitized identifiers / content marker for this build,
     - verifies every lookup and every watchdog channel,
     - rebuilds the protected release DLL and verifies it,
     - rebuilds SlinkyPhoenix.exe with the new DLL and the new baseline embedded,
       updates the local copies (dist, Desktop, release) and portable zips,
     - swaps itself in (using a .new copy while running) and relaunches.
   The new process then continues with the current (new) client.jar. A second
   Phoenix update on a later day repeats the same automatic cycle; no manual
   steps are needed when the pipeline succeeds.
2. Finds a running Phoenix 1.8.9 game process, or starts Phoenix directly
   from the PhoenixLauncher resolved.json, or falls back to Phoenix Launcher.
3. Waits for the game window.
4. Extracts/copies the DLL into a fresh random subdirectory of a marker-safe
   temp root using a name that contains none of the watchdog's filename markers
   (default phx_overlay.dll, or the marker-safe name from overlay_name.txt /
   the embedded watchdog rules) and injects it with LoadLibraryW. The deploy
   directory is never used as the module path, so the folder name cannot trip
   a future filename check.
5. Prints only "injecting...." on the console. No log files are written by the
   exe (the update pipeline keeps its own log in ~/.slinky/phoenix_update/).

Usage
-----
Double-click SlinkyPhoenix.exe and wait for the game to open. The menu key in
game is RIGHT SHIFT (inside a world).

If Phoenix has been updated and the auto-update pipeline wrote a different
DLL name to overlay_name.txt next to the exe, that name is used for the
temporary extraction file.

Auto-update requirements
------------------------
- The source tree must be discoverable: SLINKY_SOURCE_ROOT environment
  variable, tools/source_root.txt next to the exe (relative path is preferred),
  a parent directory containing CMakeLists.txt, or one of the conventional
  locations %USERPROFILE%\OpenSlinky / Desktop\OpenSlinky-GitHub /
  Desktop\OpenSlinky.
- Python 3, LLVM (clang-cl), CMake and Ninja must be available (same tools used
  for a manual release update).
- If the pipeline fails it rolls back its source changes and keeps the existing
  DLL; the game still starts.

Rebuild
-------
  build.cmd [path\to\phx_overlay.dll]

Uses the built-in .NET Framework 4.x csc.exe (no Visual Studio required). The
build embeds the DLL, ..\tools\phoenix_update\baseline.json and
..\tools\phoenix_update\watchdog.json. The default DLL path is
..\dist\SlinkyPhoenix\phx_overlay.dll. Rebuild the exe after the DLL changes, or
let update.py rebuild it automatically after an automatic Phoenix update.
