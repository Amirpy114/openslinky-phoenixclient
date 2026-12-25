# Versioned Phoenix mappings

OpenSlinky's Phoenix support is written against one **mapping set**: the
compact snapshot (`baseline.dat.gz`), its metadata (`baseline.json`), the
bridge/watchdog data and the manual pins (`overrides.json`) captured for an
exact Phoenix `client.jar`.

`tools/phoenix_update/mappings.py` is the version-aware entry point for that
data. It does four things:

1. **Runtime version detection** (`detect_installation`)
   - Minecraft version: `id` from the instance's `resolved.json` (normally
     `1.8.9`).
   - Loader: `phoenix` (the only supported loader in `SUPPORTED_LOADERS`).
   - Exact game build: SHA-256 and size of the installed `client.jar`.
   - The Phoenix instance is found from `SLINKY_PHOENIX_JAR` or from
     `%APPDATA%\PhoenixLauncher\instances\<instance>\client\client.jar` (newest
     jar wins when several instances exist). `SLINKY_RESOLVED_JSON` can override
     the `resolved.json` path in tests or portable setups.
2. **Mapping selection** (`select_mapping`) — exactly one of four states:

   | status | exit code | meaning | action |
   |---|---|---|---|
   | `up_to_date` | `0` | detected `client.jar` SHA-256 equals the active mapping set | launch normally |
   | `update_pending` | `10` | supported Minecraft/loader version, different `client.jar` | run the automatic remapper (`update.py`) |
   | `unsupported` | `3` | Minecraft version or loader is not in the registry | fail gracefully, do not inject |
   | `error` | `1` | missing/broken installation, registry or mapping files | log clearly, leave everything untouched |

   Only the **active** mapping set is used for resolving names. Archived
   entries stay in the registry as metadata for diagnostics; they are never
   mixed with a DLL built against a different jar.
3. **Mapping resolution** (`MappingResolver`)
   - `resolve_class(name)`, `resolve_method(cls, name, desc)`,
     `resolve_field(cls, name, desc)` and `resolve(kind, cls, name, desc)`.
   - Resolution order: explicit aliases (`overrides.json` plus optional
     `class_map.json` / `member_map.json` listed in the mapping entry), then
     the compact baseline snapshot.
   - Descriptor-less lookup of an overloaded method is ambiguous and returns
     `None` instead of guessing. Missing names also return `None`.
4. **State recording** (`record_state`) — atomically writes
   `~/.slinky/phoenix_update/mapping_state.json` (override the folder with
   `SLINKY_STATE_DIR`) with the latest status, reason, mapping id, detected
   versions and jar hash. This is the place to look when a launch or update
   reported a version/mapping problem.

## Registry (`mappings.json`)

`tools/phoenix_update/mappings.json` is a small schema-validated registry:

```json
{
  "schema": 1,
  "mappings": [
    {
      "id": "phoenix-1.8.9-3064285c236b",
      "minecraft_version": "1.8.9",
      "loader": "phoenix",
      "loader_version": "v3.9.1-2652",
      "jar_sha256": "3064285c236b...",
      "jar_size": 30672998,
      "label": "v3.9.1-2652.beta",
      "active": true,
      "created_utc": "2026-12-25T16:27:17Z",
      "files": {
        "baseline": "baseline.dat.gz",
        "baseline_meta": "baseline.json",
        "bridge": "bridge.json",
        "watchdog": "watchdog.json",
        "overrides": "overrides.json"
      }
    }
  ]
}
```

Rules enforced by `load_registry` / `write_registry`:

- `schema` must equal `1`; `mappings` must be a non-empty list.
- Every entry needs non-empty `id`, `minecraft_version`, `loader`,
  `jar_sha256` and baseline file names.
- Exactly one entry is `active`; a corrupt registry is rejected and can be
  repaired from `baseline.json` with `mappings.py --sync`.
- If `mappings.json` is absent (for example an older checkout), the registry
  is synthesized from `baseline.json` for compatibility.

`update.py` calls `ensure_registry()` at startup, and after a successful
remap/baseline refresh calls `register_active()` with the detected Minecraft
version and jar hash. Previous sets remain in the registry as inactive entries.
`update.py` also refreshes `baseline.json` with `minecraft_version`, `loader`
and `loader_version`, and passes these values to `make_baseline.write_baseline`.

## CLI

```powershell
python tools/phoenix_update/mappings.py --check          # 0 / 10 / 3 / 1
python tools/phoenix_update/mappings.py --detect --json  # detection report
python tools/phoenix_update/mappings.py --sync           # repair registry from baseline.json
python tools/phoenix_update/mappings.py --resolve-class YEn
python tools/phoenix_update/mappings.py --resolve-method "YEn qwe (I)V"
python tools/phoenix_update/mappings.py --resolve-field "YEn fld I"
```

## Update transaction and rollback

All writes that belong to one update are covered by one `FileTransaction` in
`update.py`:

- translated sources: loader (`src/engine/gui/jni_ids_phoenix.cpp`), hook
  tables (`src/engine/jni/hook_tables.inc`) and bridge files,
- `tools/phoenix_update/bridge.json`,
- `src/data/rdata.s` (sanitize plan + polymorph) and the generated content
  marker header when changed,
- `baseline.dat.gz`, `baseline.json`, `watchdog.json` and `mappings.json`.

The baseline/watchdog/mapping refresh now happens **before** the build, inside
the transaction. If writing, sanitizing, building, protecting or watchdog
verification fails, every covered file is restored byte-for-byte (files that
did not exist before are removed again) and `mapping_state.json` records
`rolled_back`. The previously deployed DLL is not replaced when verification
fails. Only after the build and overlay verification succeed is the
transaction committed; the backup stays under
`~/.slinky/phoenix_update/backups/<timestamp>/` for manual recovery.

Failure states written to `mapping_state.json`: `missing`, `unsupported`,
`error`, `update_pending`, `in_progress`, `aborted` (hard remap/verification
errors), `rolled_back`, `failed` (backup could not be created), `updated`.
On an unexpected Python exception the log gets the traceback and the state is
`exception`.

## Runtime gating in `SlinkyPhoenix.exe`

The standalone app embeds the registry as `PHX_MAPPINGS_JSON` alongside
`PHX_OVERLAY_DLL`, `PHX_BASELINE_JSON` and `PHX_WATCHDOG_JSON`. Before doing
anything it reads the instance's `resolved.json` and the active embedded
mapping set:

- if the detected Minecraft version differs from the mapping set's
  `minecraft_version`, it exits with code `3` without running the updater,
  launching Java or injecting; nothing on disk is changed;
- if the version matches but `client.jar` changed, it runs `update.py`. If
  the updater itself reports unsupported (exit `3`), the app also exits
  gracefully with code `3`;
- if the version and jar match, it launches/injects normally.

If `resolved.json` has no `id`, the single embedded active mapping version is
used (same inference rule as `mappings.py`). A missing registry resource or
unreadable installation falls back to the pre-existing baseline-hash behavior
so old layouts keep working.

Loader/app hardening around this flow:

- named timeouts (`InjectWaitTimeoutMs`, `UpdaterTimeoutMs`,
  `UpdaterKillWaitMs`), a killed updater is waited on briefly so file locks are
  released;
- `Process` handles (game process, enumerated Java processes, launcher,
  self-update launcher, updater) are disposed deterministically; the directly
  started game process is disposed in a `finally` block in `Run()`;
- updater output is streamed live (stdout/stderr) to the console and to
  `app.log`, including watchdog rule diffs extracted from the new jar; the exe
  logs the old/new jar hash, the `overlay DLL changed` line with old/new DLL
  SHA-256 and size, and the injection result;
- after a successful update the running exe continues to launch/inject with the
  freshly deployed DLL (or its `.new` copy when the deployed DLL is locked) and
  queues `SlinkyPhoenix.exe.new` to replace the executable once this process
  exits; failures are logged with the updater exit code and keep the existing
  DLL/sources (rollback in `update.log`);
- console output starts with `injecting....` followed by `[SlinkyPhoenix]`
  status lines; the same lines are appended to
  `~/.slinky/phoenix_update/app.log` (or `SLINKY_STATE_DIR/app.log`). No log is
  written beside the exe; the update pipeline keeps `update.log` and
  `mapping_state.json` under `~/.slinky/phoenix_update/`.

## Tests

```powershell
python tools/phoenix_update/test_mappings.py
```

Covered: detection from `resolved.json` + jar hash, all selection states,
registry validation and repair, legacy fallback, `register_active` history,
`MappingResolver` class/method/field resolution (including aliases and
ambiguous overload handling), `mapping_state.json` recording, `FileTransaction`
rollback, and an `update.run()` failure that must restore sources, bridge
files, rdata, marker header, baseline, watchdog rules and `mappings.json`
byte-for-byte. The test works in a temporary directory and never modifies the
real source tree or deployed files.

After changing any mapping code, also run the existing regressions:

```powershell
python tools/phoenix_update/test_update_remap.py
python tools/phoenix_update/test_update_remap.py --shuffle
python tools/phoenix_update/test_polymorph.py
python tools/phoenix_update/test_watchdog_guard.py
```
