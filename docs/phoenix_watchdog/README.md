# Phoenix Watchdog — readable reconstruction

This folder contains a human-readable Java reconstruction of the anti-injection
watchdog shipped inside Phoenix Client for Minecraft 1.8.9, version
`v3.8.5-2652.beta` (`client.jar`, SHA-256
`e3ba1bf2d1e2667c377e3a8b1ed9d799e4051054ffb63d035228efd9d74e2902`).

It was reconstructed from the JVM bytecode of the obfuscated classes below and
is intended for analysis, research and interoperability work (for example, to
understand why an injected overlay can terminate the game). It is **not** the
official Phoenix source code and is not affiliated with or endorsed by Phoenix.

## Original → readable class map

| Original | Readable | Role |
| --- | --- | --- |
| `DWa` | `WatchdogScheduler` | Starts the daemon thread, schedules scans, halts the JVM |
| `xif` | `ModuleScanner` | Walks loaded native modules and applies the checks |
| `Cck` | `WatchdogSignatures` | All signatures, file hashes, PE section parser, memory/zip scanners |
| `UVb` | `ProcessModule` | Record `(path, baseAddress, size)` + `ReadProcessMemory` helper |
| `rWf` | `AgentArgumentCheck` | Inspects JVM `-javaagent:` arguments |
| `oSc` | (removed) | Base64 + XOR string obfuscation, replaced by plain constants |

Entry point: `net.minecraft.client.main.Main.main(String[])` calls `DWa.n0a()`,
which maps to `WatchdogScheduler.start()`.

## Lifecycle

1. `WatchdogScheduler.start()` returns immediately on Android.
2. It creates a single daemon thread named `Phoenix-Worker` (original used
   Guava's `ThreadFactoryBuilder`).
3. It submits `checkLaunchArguments()` once (`DWa.Ot()`):
   - scans `ManagementFactory.getRuntimeMXBean().getInputArguments()` for
     arguments starting with `-javaagent:`;
   - strips any `=options` suffix, opens the referenced file as a zip/jar and
     checks all entry names against the signature list;
   - if the file exists and at least **2** signatures match → halt.
4. On Windows it creates one `ModuleScanner` and schedules `scanOnce()` with
   `scheduleWithFixedDelay(..., initialDelay = 0, delay = 5, SECONDS)`
   (`DWa.A3a = 5`). The first scan runs immediately.
5. When any check returns a non-null reason, `DWa.PJj()` executes
   `Runtime.getRuntime().halt(1)` — an immediate JVM exit with no shutdown
   hooks, no stack trace and no logging.
6. If any exception is thrown during a scheduled scan, the exception is caught
   and the scheduled future is cancelled (`cancel(false)`); the watchdog then
   stops silently instead of retrying.

## Detection channels

Detection reasons are plain strings returned by `ModuleScanner.inspect(...)`:

| Reason | Condition |
| --- | --- |
| `"file name"` | `new File(modulePath).getName().toLowerCase(Locale.ROOT).contains("slinky")` |
| `"known file"` | File length equals one of 4 known sizes **and** SHA-256 matches the stored hash |
| `"section"` | First 4 KiB of the module image is a valid PE32/PE32+ header and a section name (8 bytes, trimmed) starts with `".slinky"` |
| `"names"` | Module is **not** located under the directory containing `ntdll.dll`, and its image contains **at least 2** of the 6 signatures below |
| `"agent"` | A `-javaagent:` jar exists and its zip entry names (raw `/` or replaced with `.`) contain **at least 2** of the 6 signatures |

Details:

- `ModuleScanner` calls `Kernel32Util.getModules(GetCurrentProcessId())` (JNA
  Toolhelp32) and remembers already-inspected modules in a `HashSet`.
  `retainAll(currentModules)` drops unloaded modules, so a module is inspected
  once per load.
- The PE section check reads only the first `4096` bytes of the module image.
- The image string scan reads windows of `65536` bytes with a `4096` byte
  overlap (`step = 61440`) and stops as soon as 2 signatures are found.
- Memory reads use `ReadProcessMemory` on the current process; on failure it
  retries in `4096`-byte chunks.
- Signature matching is a plain substring search over the buffer decoded as
  ISO-8859-1.

## Decoded constants

File-name marker (`Cck.f6f`): `slinky`

Section-name prefix (`Cck.at`): `.slinky`

Image / agent / zip signature list (`Cck.y_c`):

1. `SlinkyHooks13`
2. `SlinkyChannelHandler`
3. `slinky_handler`
4. `slinky_init`
5. `dev/slinky/module/ModuleManager`
6. `dev.slinky.inject.Bootstrap`

Known-file table (`Cck.y_c`, size → SHA-256):

| Size (bytes) | SHA-256 |
| --- | --- |
| 46087920 | `cc96a657c49c9aac0da696c3c61cde1b44ec39a0ae08f9a1d2198dc16a13cf81` |
| 9497088 | `5017c1c70874416396a5ade2b29852ea92c9cdb4c3801aa6ae0fa9f123f20934` |
| 3486692 | `907d59a0b473c777b030fc5bd2edb778c90e7c8ca56fbd98fe2c5fd48ac85798` |
| 2464256 | `47d00a4fb5b08701fc895ab62803ecbf68c5486fc41a721b51e13d060691a3c9` |

The literal `-javaagent:` prefix was also stored encrypted in `rWf.<clinit>`
(`EfB2LYMg6hNBwD8=`).

### String obfuscation (`oSc.ykg`)

All strings above were stored in `Cck.<clinit>` as standard Base64 of
`plainByte[i] XOR key[i % 16]` with:

```
key = { 60, 154, 23, 91, 226, 65, 141, 118, 47, 180, 5, 201, 110, 211, 26, 136 }
```

decoded as ISO-8859-1. The readable sources use the decoded plain constants.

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

- the DLL is deployed as `phx_overlay.dll` (no `slinky` in the file name);
- its section names are standard (`file name` / `section` checks pass);
- scanner strings in `src/data/rdata.s` are renamed to neutral identifiers, so
  fewer than two signatures appear in the module image (`names` check passes);
- the DLL is injected with `LoadLibrary`/`CreateRemoteThread`, not as a
  `-javaagent` (`agent` check passes);
- the built binary's size and SHA-256 are not in the known-file table
  (`known file` check passes).

## Staying clean across Phoenix updates

- the automatic update pipeline (`tools/phoenix_update/update.py`) calls
  `tools/phoenix_update/watchdog_guard.py` on every new `client.jar`;
- `watchdog_guard.py` re-derives the filename/section markers, signature list,
  match threshold, known-file hashes, scan window and scheduler period without
  relying on obfuscated class names, stores them in `watchdog.json`, and logs
  any difference from the previous version;
- signature strings newly present in emitted `src/data/rdata.s` data are given
  same-length neutral replacements via `tools/sanitize_phoenix_strings.py
  --plan`, and the rebuilt DLL is verified against every channel (file name,
  PE sections, known-file hashes, decrypted-image string scan) before deploy;
- a conflict that cannot be repaired automatically (e.g. a PE section marker
  matching a standard section, or an unfixable string hit) aborts the update
  and restores the previous sources so the existing DLL keeps working.

## Disclaimer

Reconstructed from bytecode for research and interoperability. Phoenix is a
third-party client and its code and behaviour are its authors' responsibility.
Use at your own risk; no warranty is provided.
