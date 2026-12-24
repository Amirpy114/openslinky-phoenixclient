<h1 align="center">NEW LINKS - SKID SOLUTIONS GIT</h1>
<h2 align="center">
  All repositories: <a href="https://git.skidsolutions.xyz/Skid-Technology">https://git.skidsolutions.xyz/Skid-Technology</a><br>
  This repository: <a href="https://git.skidsolutions.xyz/Skid-Technology/OpenSlinky">https://git.skidsolutions.xyz/Skid-Technology/OpenSlinky</a>
</h2>

<hr>

<p align="center">
  <img src="assets/ss.png" alt="Open Slinky Banner" width="350" />
  <br>
  <font size="6"><b>Open Slinky</b></font>
  <br>
  <font size="3">by Skid Solutions</font>
  <br>
  <font size="2">credits to cat;
</p>

---

<p align="center">
  <a href="https://discord.gg/AEwatvnvSf">https://discord.gg/AEwatvnvSf</a>
</p>

<p align="center">
  <img src="assets/jak.jpg" alt="java hooks" height="150" />
  <img src="assets/hack.jpg" alt="unload" height="150" />
  <img src="assets/deobf2.png" alt="symbol recovery" height="150" />
  <img src="assets/deobf.jpg" alt="readable names" height="150" />
</p>

This is a very accurate reconstruction based on Slinky behavior on runtime. However this doesn't contain any generated AI artifacts that weren't there on the original Slinky.

---

## About

Open Slinky is a readable C++ reconstruction of the Slinky client for Minecraft
1.8.9. The client is injected into the game process as a native DLL; it hooks the
game at the Java bytecode level through JVMTI, dispatches events to the module
system, and renders its interface through NanoVG.

This edition is cleaned up for development:

- address-based file and function names have been replaced with descriptive
  ones; the original symbols are recorded in `docs/symbol-map.json` (functions)
  and `docs/global-symbol-map.json` (`data_<rva>` / `rdata_<rva>` globals and
  the `*_part` event handlers), and inferred names are listed in
  `docs/renames.md`;
- assembly used only for byte-exact code generation has been removed; the
  remaining `asm` tokens are symbol aliases, not instructions;
- the client's data tables remain in `src/data` because the code links against
  them (fonts, strings, module descriptors).

---

## How to build

### Prerequisites

- **LLVM** — clang-cl, lld-link, llvm-rc and llvm-mt on `PATH`
- **CMake** 3.20 or newer
- **Ninja**
- **Windows x64**
- **Java Development Kit 8** — runtime for Minecraft 1.8.9; not required to
  compile the DLL

### 1. Configure

```powershell
cmake -S . -B build -G Ninja `
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-windows-clang-cl.cmake
```

If Ninja is not on `PATH`, add
`-DCMAKE_MAKE_PROGRAM=C:/path/to/ninja.exe`.

### 2. Build

```powershell
cmake --build build
```

Output:

- `build/slinky.dll`

### 3. Public release build (protected)

```powershell
cmake -S . -B build-release -G Ninja `
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-windows-clang-cl.cmake `
  -DCMAKE_BUILD_TYPE=Debug -DSLINKY_RELEASE=ON
cmake --build build-release
python tools/protect_release.py --dll build-release/slinky.dll `
  --map build-release/slinky.map --out build-release/slinky.protected.dll `
  --plain build-release/slinky.plain.dll
```

Then copy `build-release/slinky.protected.dll` to the portable launcher folder as
`dist/SlinkyPhoenix/phx_overlay.dll` (the neutral file name avoids Phoenix's
"slinky"-filename watchdog). `python tools/sanitize_phoenix_strings.py` removes the
remaining watchdog scanner strings from `src/data/rdata.s`; it is idempotent and
already applied in the repository.

The release build compiles all diagnostics out and `protect_release.py` strips debug
data, patches the `.rdata` encryption magic and encrypts `.rdata` (except the Windows
import structures and base-relocation slots). `src/platform/win/rdata_protect.cpp`
decrypts it at the top of `DllMain` before any engine code runs. Run the packaging
script only while the game is closed; it writes the protected DLL directly.
This raises the cost of static analysis (no module names, JNI strings, log formats,
symbols or PDB path in the file at rest) but cannot make native code impossible to
reverse engineer.

### 4. Automatic Phoenix updates

`tools/phoenix_update/` keeps a compact baseline of the Phoenix-specific class
closure (`baseline.dat.gz`, keyed by the SHA-256 of `client.jar`). When Phoenix
ships a new `client.jar`, the standalone app (`SlinkyPhoenix.exe`) checks the
embedded baseline hash before launching the game and runs `update.py`
automatically; the PowerShell launcher (`dist/SlinkyPhoenix/Run-Phoenix-Slinky.ps1`,
mirrored in the diagnostic scripts) does the same before start-up:

1. parse the new jar and match every baseline class, method and field with a
   rename-invariant matcher (no manual pins required),
2. recover the Phoenix watchdog rules from the new jar
   (`tools/phoenix_update/watchdog_guard.py`): filename/section markers,
   signature strings, match threshold, known-file hashes, scan window and
   scheduler period. Any newly flagged signature string found in emitted
   `src/data/rdata.s` data gets a same-length neutral replacement which is
   passed to `tools/sanitize_phoenix_strings.py --plan`; changes against the
   previous rules are logged and stored in `tools/phoenix_update/watchdog.json`,
3. rewrite the loader (`src/engine/gui/jni_ids_phoenix.cpp`), the hook tables
   (`src/engine/jni/hook_tables.inc`) and `bridge.json` /
   `src/engine/jni/jni_packet_and_render_accessors.cpp` /
   `src/engine/jni/jni_player_accessors.cpp` / `src/engine/base/java_natives_frame.cpp`,
4. verify every translated class, member and hook site against the new jar,
5. rebuild `build-release` (protected release when that build dir exists, otherwise
   `build` Debug), run `protect_release.py`, and verify the built DLL against
   every watchdog rule: deploy file name, PE section names, known-file
   size/SHA-256 (padded if it ever collided), and the runtime
   signature-string scan on the decrypted/plain image. If the filename marker
   would match `phx_overlay.dll`, a marker-safe name is chosen and written to
   `overlay_name.txt`, which the launchers read,
6. deploy the verified DLL and refresh the baseline and `watchdog.json`,
7. rebuild `app/SlinkyPhoenix.exe` with the new DLL and baseline embedded, update
   the local copies (`app`, `release`, `dist/SlinkyPhoenix`, deploy dirs), refresh
   the deployed update tools and portable zips. If the running app executable is
   locked, a `.new` copy is written and the app swaps it in and relaunches on the
   next start.

This is what keeps the DLL working across daily Phoenix updates without manual
intervention: a full synthetic re-obfuscation test (5,323 renamed classes plus
all methods/fields, `test_update_remap.py`, also with `--shuffle` for randomized
declaration order) verifies every class and seed mapping, distinguishes
semantically identical twins from weak fallback ambiguity, and rejects any
loader / hook / bridge member that would depend on a weak fallback. The
watchdog guard re-derives every rule set from the new jar on each update. The
update pipeline is pure Python + the local build toolchain; the update log is
in `~/.slinky/phoenix_update/update.log`.

If any verification fails (including an ambiguous required member mapping or a
watchdog conflict that cannot be fixed automatically) the sources are rolled
back and the existing deployed DLL is kept, so the game can still start.
Logs, backups and failed translation reports live in `~/.slinky/phoenix_update/`.
Manual use:

```powershell
python tools/phoenix_update/update.py --check    # exit 10 when client.jar changed
python tools/phoenix_update/update.py            # remap + rebuild + deploy
python tools/phoenix_update/update.py --force --no-build --no-deploy   # dry run
python tools/phoenix_update/test_update_remap.py --shuffle   # shuffle durability test
python tools/phoenix_update/make_baseline.py     # re-snapshot the current jar
```

The launcher passes `-NoUpdate` to skip the check; when Python or the build
toolchain is unavailable the update is skipped and the existing DLL is used.
`tools/phoenix_update/source_root.txt` (generated in the deployed folder, or the
`SLINKY_SOURCE_ROOT` environment variable) points the deployed launcher at the
source tree.

### 5. Source-only export (GitHub-ready)

```powershell
python tools/export_source.py --out ../OpenSlinky-GitHub --zip ../OpenSlinky-GitHub.zip
```

This copies only source/text files: `build*`, `dist`, `release`, compiled
binaries (`.exe`, `.dll`, `.obj`, ...), PDBs, `__pycache__`, logs, archives and
backup files (`*.bak*`) are excluded. The same rules are mirrored in `.gitignore`.

### 6. Phoenix watchdog reference

`docs/phoenix_watchdog/` is a readable Java reconstruction of Phoenix's
anti-injection watchdog (current schema: `VPh`, `uCl`, `srg`, `bjl`, `Cjb`,
`sec`, `yld`) with its decoded constants and a standalone Maven project. It
documents the detection channels (PE section prefix, image signature strings
plus the `net/minecraft/` content marker, `-javaagent` jar, the
`classRedefinedCount` monitor and the reflective `Runtime.halt(1)` scheduler)
and why the deployment used here passes all of them.

### 7. Standalone single-file app (`app/SlinkyPhoenix.exe`)

`app/SlinkyPhoenix.cs` is a small standalone launcher/injector built with the
built-in .NET Framework 4.x `csc.exe`:

```bat
cd app
build.cmd ..\dist\SlinkyPhoenix\phx_overlay.dll
```

The build embeds the protected DLL as a managed resource (`PHX_OVERLAY_DLL`)
and the update baseline (`PHX_BASELINE_JSON`), so the resulting
`SlinkyPhoenix.exe` needs no external DLL and can detect Phoenix updates
itself. On launch it checks the installed `client.jar` hash, runs the automatic
update pipeline when Phoenix changed (rebuilding DLL + itself and relaunching),
then finds a running Phoenix 1.8.9 game or starts one (directly from
`resolved.json`, with Phoenix Launcher as fallback), waits for the game window,
extracts the DLL to `%TEMP%\phx_overlay.dll` (or the name in
`overlay_name.txt` beside the exe) and injects it with `LoadLibraryW`. Its only
console output is `injecting....`; the exe itself writes no log files. Rebuild
the exe after manual DLL changes, or let `update.py` rebuild it automatically
after an automatic Phoenix update.

### Running

Inject `slinky.dll` (deployed as `phx_overlay.dll` for Phoenix 1.8.9) into the
running Minecraft 1.8.9 process with `LoadLibrary`. Start-up runs on its own
thread; the client interface is opened with its GUI key. The last interface tab
unloads the client: it saves the settings, removes the Java hooks and frees the
library.

---

## Project layout

```
src/engine/         hooks, JNI/JVMTI, GUI, module manager, math, shared services
src/logic/          per-module behaviour (.cpp) and its descriptor callbacks / settings page (.h)
src/platform/       Windows layer, GL loader, NanoVG integration
src/data/           data tables (fonts, strings, descriptors) - required to link
include/slinky/     public headers
app/                standalone SlinkyPhoenix.exe source (embedded-DLL launcher/injector)
docs/               design notes and the symbol map
third_party/        NanoVG and GL headers
```

## Notes

- Start-up, teardown, the window hook and the unload thread were virtualised in
  the original image and are reconstructed in `src/engine/protected/`.
- `docs/symbol-map.json` maps every original `fn_<rva>`, `logic_<rva>`,
  `cb_<rva>`, `reg_<rva>` and `aux_<rva>` symbol to its readable name.
- Settings and profiles are stored in `~/.slinky` (`settings`, `profiles/`).
- `src/data/*.s` and `src/platform/win/chkstk.s` are data/compiler-support
  sections, not client code, this is 1 to 1 logic but may have some issues that we didnt find.

## Credits

- Original client: Slinky
- Reconstruction: Claude (VMProtect devirtualization), DeepSeek (decryption),
  GLM and Claude (symbol recovery)

## Legal & disclaimers

- **Affiliation:** This is an independent development. It is **NOT AN OFFICIAL
  SLINKY PRODUCT**, is not approved by or associated with the original authors,
  and is not affiliated with Mojang or Zelix Pty Ltd.
- **Assets & code:** No un-obfuscated original source code is distributed
  directly within this repository. The `src/data` tables are the client's own
  data required for linking; all third-party assets and code belong to their
  respective owners.
- **Purpose:** research and preservation. Use at your own risk.
