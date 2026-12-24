# Phoenix Watchdog — readable reconstruction

This folder contains a human-readable Java reconstruction of the anti-injection
watchdog shipped inside Phoenix Client for Minecraft 1.8.9, current build
`client.jar` (SHA-256
`ccaa7ab3ad1f34acfc21e8a08a8b1a6508b914caf2a1a384dedc9371451a2dc7`,
30,659,674 bytes).

It was reconstructed from the JVM bytecode of the obfuscated classes below and
is intended for analysis, research and interoperability work (for example, to
understand why an injected overlay can terminate the game). It is **not** the
official Phoenix source code and is not affiliated with or endorsed by Phoenix.

## Original → readable class map

| Original | Readable | Role |
| --- | --- | --- |
| `VPh` | `WatchdogScheduler` | Daemon thread `Phoenix-Worker`, random-delay scheduling, reflective `Runtime.halt(1)` |
| `bjl` | `ModuleScanner` | Walks loaded native modules and applies the section / image checks |
| `srg` | `WatchdogSignatures` | Signatures, `net/minecraft/` content marker, PE section parser, memory/zip scanners |
| `Cjb` | `ProcessModule` | Record `(path, baseAddress, size)` + Toolhelp32 enumeration and `ReadProcessMemory` helper |
| `uCl` | `RedefinitionMonitor` | Watches `java.lang.Class.classRedefinedCount` on 15 game classes through `sun.misc.Unsafe` |
| `sec` | `AgentArgumentCheck` | Inspects JVM `-javaagent:` arguments and scans the agent jar |
| `yld` | `StringDecoder` | Base64 + XOR string obfuscation (`yld.Aqa(String)`) |
| `rda` | `Platform` | Platform predicates `rda.hem()` (Android) and `rda.qen()` (Windows) |
| `Cjb.k3e/MVa/size` | `ProcessModule.path/baseAddress/size` | Record accessors used by the scanner |

Entry point: `net.minecraft.client.main.Main.main(String[])` calls `VPh.yni()`,
which maps to `WatchdogScheduler.start()`.

## Lifecycle

1. `WatchdogScheduler.start()` returns immediately on Android (`rda.hem()`).
2. It creates a single daemon thread named `Phoenix-Worker` (the original uses
   Guava's `ThreadFactoryBuilder` and `Executors.newSingleThreadScheduledExecutor`).
3. Three jobs are submitted to that single-thread executor:

   a. **Agent argument check** (`VPh.UWb()` → `sec.Csa()`, runs once):
      - scans `ManagementFactory.getRuntimeMXBean().getInputArguments()` for
        arguments starting with `-javaagent:`;
      - strips any `=options` suffix, opens the referenced file as a zip/jar and
        checks every entry name both raw (`/`) and with `.` separators;
      - if the file exists and at least **2** signatures match → halt.

   b. **Class-redefinition monitor** (`VPh.SZd(ScheduledExecutorService)`):
      - `uCl.IJ()` returns `Uj.class.getName().equals("net.minecraft.client.Minecraft")`.
        In the obfuscated Phoenix jar the class name is `Uj`, so `IJ()` is
        `false` and the monitor stays active;
      - constructs `new uCl(uCl.oRg)` with the 15 monitored game classes;
      - checks immediately, then reschedules itself after a random delay in
        `[5000, 30000]` ms (`ThreadLocalRandom.nextLong(5000, 30001)`).

   c. **Module scanner** (`VPh.SZd(ScheduledExecutorService, bjl)`, Windows only):
      - creates one `bjl` instance;
      - checks immediately, then reschedules itself after a random delay in
        `[15000, 60000]` ms (`ThreadLocalRandom.nextLong(15000, 60001)`).

4. A check returning `false` from its `BooleanSupplier` stops that loop. The
   redefinition and module loops return `true` after every clean check; for the
   module loop an `Error` returns `false` (loop stops) and any other `Throwable`
   returns `true` (loop continues).
5. When a check fails, `VPh.Sk()` halts the JVM **through reflection**:
   `Class.forName("java.lang.Runtime")` → `getMethod("getRuntime").invoke(null)`
   → `getMethod("halt", Integer.TYPE).invoke(runtime, Integer.valueOf(1))`.
   The decoded strings were `VvthOswt7BhImle8AKdz5Vk=` (class name),
   `W/9jCZcv+R9C0Q==` and `VPt7Lw==`. `Runtime.halt(1)` exits immediately
   without shutdown hooks, stack trace or logging, and on Windows the observed
   process exit code is `0xC0000409` (fail-fast termination), with no
   `hs_err_pid*` file or Application event log entry.

## Detection channels

`ModuleScanner.inspect` (`bjl.SZd(Cjb, String)`) returns one of two reasons:

| Reason | Condition |
| --- | --- |
| `"section"` | First 4096 bytes of the module image are a valid PE32/PE32+ header and a section name (8 bytes, trimmed) starts with `".slinky"` |
| `"names"` | Module is **not** located under the directory containing `ntdll.dll`, and its image contains **at least 2** of the 6 signatures **or at least 20** occurrences of the content marker `net/minecraft/` |

Agent channel (`sec.Csa()`): `"agent"` when a `-javaagent:` jar exists and its
zip entry names (raw `/` or replaced with `.`) contain **at least 2** of the 6
signatures.

Changes compared with the older Phoenix watchdog layout (`DWa/xif/Cck/UVb/rWf`):

- the **filename marker** check (`"file name"`, marker `slinky`) is gone;
- the **known-file SHA-256 table** check (`"known file"`) is gone;
- the image check now counts the content marker `net/minecraft/` in addition to
  the signatures;
- scheduling switched from `scheduleWithFixedDelay(0, 5 s)` to a jittered
  recursive `schedule()`;
- `Runtime.halt(1)` is now invoked reflectively;
- the class-redefinition monitor (`uCl`) was added.

Details:

- `ModuleScanner` calls `Kernel32Util.getModules(GetCurrentProcessId())` (JNA
  Toolhelp32) and keeps two `HashSet`s (`TVj`, `wa`): a module is inspected on
  its first **two** scans while loaded and skipped afterwards. Both sets call
  `retainAll(currentModules)`, so unloaded modules are dropped and a newly
  loaded module is inspected again.
- The PE section check reads only the first `4096` bytes of the module image.
  It runs **before** the Windows-directory exemption.
- Modules located under the same directory as `ntdll.dll` (case-insensitive
  `regionMatches` on the full path) skip the image string/content scan.
- The image scan reads windows of `65536` bytes with a `4096` byte overlap
  (`step = 61440`) and stops as soon as 2 signatures are found or the marker
  count reaches 20. `net/minecraft/` is counted per window with non-overlapping
  `indexOf(marker, index + marker.length())` calls; the count carries across
  windows.
- Memory reads use `ReadProcessMemory` on the current process; on failure the
  request is retried in `4096`-byte chunks, keeping whatever could be read.
- Signature matching is a plain substring search over the buffer decoded as
  ISO-8859-1; `zip` entry names are checked as-is and with `/` replaced by `.`.

## Class-redefinition monitor (`uCl`)

`new uCl(uCl.oRg)` initializes:

- `sun.misc.Unsafe` from the private static field `theUnsafe`
  (encoded `SPJyDowy7BBK`);
- the field offset of `java.lang.Class.classRedefinedCount`
  (encoded `X/Z2KJET6BJK0mynC7dZ50n0Yw==`);
- the class array from the 15 monitored classes in `uCl.<clinit>`:

  ```
  Uj   JS   lVe  dOk  sId  MXe  qtl  Rja  CJb  j6a  syj  GTh  vTh  YDc  drm
  ```

`uCl.l6a()` loops over those classes and returns `true` as soon as one of them
has `classRedefinedCount > superclass.classRedefinedCount` (both read through
`Unsafe.getIntVolatile`).

Why this matters: HotSpot increments `classRedefinedCount` on every class
passed to JVMTI `RetransformClasses` **and on its subclasses**. Slinky used
JVMTI retransforms on the hooked game classes (`Uj`, `syj`, `GTh`, `dOk`,
`sId`, `Rja`, ...), so the monitor saw a higher counter on the redefined class
than on its superclass and halted the game 5–30 seconds later.

### Mitigation in the DLL

`src/engine/jni/redefine_guard.cpp` (declared in
`include/slinky/redefine_guard.h`) snapshots `classRedefinedCount` for **every
loaded class** via JVMTI `GetLoadedClasses` before a `RetransformClasses` call,
then restores every counter that HotSpot changed (including subclasses) right
after the call. The snapshot is used around:

- the hook installer's per-class retransforms (`hook_installer.cpp`);
- the deferred `WorldClient` (`Rja`) retransform and hook removal
  (`classfile_hooks.cpp`);

If the full snapshot cannot be taken, the code falls back to restoring the
target class counter alone. With the full snapshot, a live test of the built
overlay stayed alive for 70 s after injection (watchdog monitor armed at
5–30 s, overlay memory scan at the end still clean), whereas the unmitigated
build exited with `0xC0000409` roughly 16 s after injection.

## Decoded constants

Section-name prefix (`srg.iLf`, encoded `Eul7Mowq9A==`): `.slinky`

Content marker (`srg.UWb`, encoded `b/Z+NYk4xRlA33b4XQ==`): `net/minecraft/`

Image / agent / zip signature list (`srg.hJj`):

1. `SlinkyHooks13`
2. `SlinkyChannelHandler`
3. `slinky_handler`
4. `slinky_init`
5. `dev/slinky/module/ModuleManager`
6. `dev.slinky.inject.Bootstrap`

Thresholds and geometry:

| Field | Value | Meaning |
| --- | --- | --- |
| `srg.W4n` | 8 | PE section name field size |
| `srg.xvl` | 40 | `IMAGE_SECTION_HEADER` size |
| `srg.slh` | 24 | minimum PE header window |
| `srg.nui` | 2 | signature match threshold |
| `srg.c3g` | 20 | content marker threshold |
| `srg.Z4e` | 65536 | scan buffer / window size |
| inline | 61440 | window step (65536 − 4096 overlap) |
| inline | 4096 | PE probe size / fallback read chunk (`Cjb.kph`) |

Scheduler constants (`VPh`):

| Field | Value |
| --- | --- |
| `VPh.E4m` / `VPh.ihb` | 5000 / 30000 ms — class monitor delay bounds |
| `VPh.ddh` / `VPh.YIl` | 15000 / 60000 ms — module scanner delay bounds |
| thread name | `Phoenix-Worker` |

Encoded strings:

| Encoded | Decoded | Used by |
| --- | --- | --- |
| `SPJyDowy7BBK` | `theUnsafe` | `uCl` constructor |
| `X/Z2KJET6BJK0mynC7dZ50n0Yw==` | `classRedefinedCount` | `uCl` constructor |
| `Uv9jdY8o4xNMxmSvGv155FX/eS/MDOQYStd3qAin` | `net.minecraft.client.Minecraft` | `uCl.<clinit>` (`qEj`), used by `IJ()` |
| `VvthOswt7BhImle8AKdz5Vk=` | `java.lang.Runtime` | `VPh.Sk()` |
| `W/9jCZcv+R9C0Q==` | `getRuntime` | `VPh.Sk()` |
| `VPt7Lw==` | `halt` | `VPh.Sk()` |
| `EfB2LYMg6hNBwD8=` | `-javaagent:` | `sec.<clinit>` (`pmk`) |
| `Eul7Mowq9A==` | `.slinky` | `srg.<clinit>` (`iLf`) |
| `b/Z+NYk4xRlA33b4XQ==` | `net/minecraft/` | `srg.<clinit>` (`UWb`) |

### String obfuscation (`yld.Aqa`)

All strings above were stored as standard Base64 of
`plainByte[i] XOR key[i % 16]`, decoded as ISO-8859-1, with:

```
key = { 60, 154, 23, 91, 226, 65, 141, 118, 47, 180, 5, 201, 110, 211, 26, 136 }
```

The key is byte-for-byte identical to the old `oSc.ykg` key. The readable
sources use the decoded plain constants.

## Build

Requires Java 17 and JNA 5.13+ (`jna` and `jna-platform`). Maven:

```bash
mvn package
```

Or directly:

```bash
javac -cp "jna-5.13.0.jar;jna-platform-5.13.0.jar" -d out \
  src/phoenix/watchdog/*.java
```

No `main` method is included: the original watchdog is a library called from
Minecraft's `Main.main`. To exercise it from your own harness, call
`phoenix.watchdog.WatchdogScheduler.start()`.

## Why this matters for Slinky

Every watchdog channel is avoided by keeping injected artefacts outside the
fingerprint set:

- the DLL is deployed as `phx_overlay.dll` (no filename marker exists in
  schema 2; the default name is kept for compatibility);
- its section names are standard (`section` check passes);
- scanner strings in `src/data/rdata.s` are renamed to neutral identifiers, so
  fewer than two signatures appear in the module image (`names` signature check
  passes);
- **content marker relocation**: `src/platform/win/string_reloc.cpp` runs at
  DLL attach (after `.rdata` decryption in release builds) and clears every
  NUL-terminated string inside the PE `.rdata` section that contains the
  watchdog's content marker. The marker is compiled from the generated
  `src/platform/win/phx_marker.inc` (XOR-encoded, regenerated by `update.py`
  from the extracted rules), so a changed marker does not require a C++ change.
  For the current `net/minecraft/` overlay this clears 225 strings and reduces
  the marker count from 261 to 0 (threshold 20, verified both statically and by
  scanning the loaded module in memory after injection). Direct marker references
  in code are wrapped with `phx_str()` so the pointers resolve to the cleared
  buffer instead of the original text; marker text outside `.rdata` is not
  cleared and would fail verification;
- **per-install identifier polymorphism**: `tools/phoenix_update/polymorph.py`
  regenerates the neutral scanner-visible identifiers in `src/data/rdata.s`
  (both `.asciz` literals and the same names embedded in class-file `.byte`
  arrays) on every local build. Copies on different systems therefore do not
  share identical identifier bytes;
- **marker-safe module path**: the standalone app reads the embedded
  `watchdog.json` rules, sanitizes the deploy name if needed, and always
  extracts/copies the DLL into a fresh random subdirectory of a marker-safe
  temp root before `LoadLibraryW`. The deploy folder itself is never the module
  path, and `verify_overlay` checks both the deploy name and the modelled full
  runtime path;
- the DLL is injected with `LoadLibrary`/`CreateRemoteThread`, not as a
  `-javaagent` (`agent` check passes);
- `classRedefinedCount` is snapshotted and restored around every JVMTI
  `RetransformClasses` call (`uCl` monitor passes).

## Staying clean across Phoenix updates

- the automatic update pipeline (`tools/phoenix_update/update.py`) calls
  `tools/phoenix_update/watchdog_guard.py` on every new `client.jar`;
- `watchdog_guard.py` re-derives the content marker and threshold, section
  prefix, signature list, match threshold, known-file hashes (currently none),
  scan window, decoder key, scheduler delays/thread and related classes
  (`scheduler`, `scanner`, `monitor`, `agent`, `module`, `halt_classes`) without
  relying on hardcoded obfuscated class names, stores them in `watchdog.json`,
  and logs any difference from the previous version;
- signature strings newly present in emitted `src/data/rdata.s` data are given
  same-length neutral replacements via `tools/sanitize_phoenix_strings.py
  --plan` (the extracted plan takes precedence over built-in defaults), then
  `polymorph.py` randomizes those identifiers and their embedded class-file
  copies; a changed content marker regenerates `phx_marker.inc`; and the rebuilt
  DLL is verified against every channel (file name and full runtime module path
  if a future schema reintroduces a filename marker, PE sections, known-file
  hashes, signature scan, and post-relocation content-marker count) before
  deploy;
- a conflict that cannot be repaired automatically (for example a PE section
  marker matching a standard section, or marker/signature bytes in a section
  that cannot be relocated or renamed) aborts the update and restores the
  previous sources so the existing DLL keeps working;
- `tools/phoenix_update/polymorph.py` and `test_polymorph.py` keep the
  per-install identifier regeneration deterministic in layout (same lengths,
  line count and embedded class-file names) while changing every token;
- unit tests for the guard live in
  `tools/phoenix_update/test_watchdog_guard.py` (filename / section / signature
  conflicts, path-marker checks, changed-marker header round-trip and relocation,
  below-threshold pass, known-file padding, schema-2 extraction,
  content-marker relocation pass/fail, `classRedefinedCount` monitor,
  reflective halt decoding and dynamic-plan precedence).

## Disclaimer

Reconstructed from bytecode for research and interoperability. Phoenix is a
third-party client and its code and behaviour are its authors' responsibility.
Use at your own risk; no warranty is provided.
