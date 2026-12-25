SlinkyPhoenix.exe (OpenSlinky standalone app)
============================================

SlinkyPhoenix.exe is a single-file launcher/injector for Phoenix 1.8.9. The
overlay DLL, the Phoenix update baseline (baseline.json), the current watchdog
rules (watchdog.json) and the versioned mapping registry (mappings.json) are
embedded inside the exe as resources, so no external DLL is needed next to it.

What it does
------------
0. Before doing anything it detects the installed game version from the
   Phoenix instance's resolved.json (Minecraft version) and checks it against
   the active mapping set embedded in the exe. If the Minecraft version is not
   supported it exits gracefully with code 3 without starting Java, running the
   updater or changing any file. If the version is supported but the installed
   client.jar SHA-256 differs from the embedded mapping set, it runs the local
   update pipeline (tools/phoenix_update/update.py):
     - re-extracts the watchdog rules from the new jar,
     - remaps classes/methods/fields and rewrites the loader/hook/bridge sources,
     - updates the sanitized identifiers / content marker for this build,
     - verifies every lookup and every watchdog channel,
     - rebuilds the protected release DLL and verifies it,
     - rebuilds SlinkyPhoenix.exe with the new DLL, baseline and mapping
       registry embedded, updates the local copies (dist, Desktop, release)
       and portable zips,
     - publishes the freshly built DLL (or a .new copy if the deployed DLL is
       locked) next to the exe; this running process immediately continues
       with that new DLL, and the rebuilt exe is queued to replace itself
       (SlinkyPhoenix.exe.new -> SlinkyPhoenix.exe) after this run exits.
   Because this process keeps going after the updater, the update log, the
   DLL hash change, the game launch and the re-injection all stay visible in
   the same console and in app.log. A second Phoenix update on a later day
   repeats the same automatic cycle; no manual steps are needed when the
   pipeline succeeds.
   If the installed Minecraft version is supported but client.jar is already
   up to date, this step is skipped and the game launches directly.
2. Finds a running Phoenix 1.8.9 game process, or starts Phoenix directly
   from the PhoenixLauncher resolved.json, or falls back to Phoenix Launcher.
3. Waits for the game window.
4. Extracts/copies the DLL into a fresh random subdirectory of a marker-safe
   temp root using a name that contains none of the watchdog's filename markers
   (default phx_overlay.dll, or the marker-safe name from overlay_name.txt /
   the embedded watchdog rules) and injects it with LoadLibraryW. The deploy
   directory is never used as the module path, so the folder name cannot trip
   a future filename check.
5. Console output starts with "injecting...." and continues with
   [SlinkyPhoenix] status lines: version check, update detected (old -> new
   jar hash), the updater's streamed [phx-update] output (including watchdog
   rule changes), "overlay DLL changed: <old sha> -> <new sha>", executable
   replacement, game window, injection result and exit code. The same lines
   are appended to %USERPROFILE%\.slinky\phoenix_update\app.log (or
   %SLINKY_STATE_DIR%\app.log when SLINKY_STATE_DIR is set). No log file is
   written next to the exe or into the game folder. The updater keeps its own
   update.log and mapping_state.json in the same state folder.
6. Exit code 3 means unsupported Minecraft/loader version; nothing was injected
   or modified. Inject waits and the updater wait use named timeouts, and
   process handles are disposed after use.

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
  DLL; the game still starts. The failure, exit code and log paths are shown in
  the console / app.log.
- Watchdog rules (latest signature/string classes and hashes) are extracted
  from each new client.jar and compared with the previous watchdog.json; those
  name/hash changes are logged by the updater and shown by the exe. The updated
  overlay is verified before deploy; if verification fails the update is
  aborted/rolled back. The exe does not probe or adapt to watchdog internals
  inside a live game process.

Rebuild
-------
  build.cmd [path\to\phx_overlay.dll]

Uses the built-in .NET Framework 4.x csc.exe (no Visual Studio required). The
build embeds the DLL, ..\tools\phoenix_update\baseline.json,
..\tools\phoenix_update\watchdog.json and ..\tools\phoenix_update\mappings.json
(run `python tools\phoenix_update\mappings.py --sync` if mappings.json is
missing). The default DLL path is ..\dist\SlinkyPhoenix\phx_overlay.dll.
Rebuild the exe after the DLL changes, or let update.py rebuild it
automatically after an automatic Phoenix update.
