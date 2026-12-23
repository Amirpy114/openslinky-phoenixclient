#!/usr/bin/env python3
"""Remove Phoenix anti-injection scanner fingerprints from src/data/rdata.s.

Phoenix 1.8.9 (v3.8.5-2652.beta) ships a watchdog (obfuscated in current builds
as DWa/xif/Cck/UVb/rWf) that periodically inspects all loaded modules.  It
aborts the process with Runtime.halt(1) when a module's file name or PE section
matches a marker, when the file size+SHA-256 matches a known-file entry, or
when the module image / a -javaagent jar contains enough of its signature
strings.

The JVM helper class names and the netty pipeline handler name appear both as
plain string constants and inside the embedded class-file byte arrays in
src/data/rdata.s.  This script rewrites those literals to same-length neutral
names so no byte of the original scanner list remains in slinky.dll.

On a Phoenix update, tools/phoenix_update/watchdog_guard.py extracts the new
signature list from the new client.jar and passes a JSON plan of additional
same-length renames to this script:

    python tools/sanitize_phoenix_strings.py --plan plan.json [path/to/rdata.s]

plan.json is either {"old": "new", ...} or {"renames": {"old": "new", ...}}.
Any plan entry whose byte length differs between old and new is ignored.

The script is idempotent: running it on an already sanitised rdata.s changes
nothing and reports 0 replacements.
"""
import json
import os
import sys

# Built-in renames for the Phoenix v3.8.5-2652.beta watchdog signature list.
RENAMES = {
    b"SlinkyHooks13": b"PhxHookBridge",
    b"SlinkyChannelHandler": b"ChannelBridgeHandler",
    b"slinky_handler": b"phx_packet_hnd",
}

# Strings that must never remain in the emitted data even if they were not in
# the built-in rename table.
EXTRA_WATCH = [b"slinky_init", b"dev/slinky/module/ModuleManager", b"dev.slinky.inject.Bootstrap"]


def _load_plan(path):
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and isinstance(data.get("renames"), dict):
        data = data["renames"]
    if not isinstance(data, dict):
        raise ValueError("plan must be a JSON object mapping old -> new")
    return data


def _build_renames(plan):
    """Return ({old_bytes: new_bytes}, {asciz_old_line: asciz_new_line})."""
    renames = dict(RENAMES)
    for old, new in plan.items():
        if not isinstance(old, str) or not isinstance(new, str):
            continue
        ob = old.encode("latin-1", "ignore")
        nb = new.encode("latin-1", "ignore")
        if not ob or len(ob) != len(nb) or ob == nb:
            continue
        previous = renames.get(ob)
        if previous is not None and previous != nb:
            # keep the first mapping for a given old string
            continue
        renames[ob] = nb

    asciz = {}
    for old, new in renames.items():
        if len(old) != len(new):
            continue
        try:
            olds = old.decode("ascii")
            news = new.decode("ascii")
        except UnicodeDecodeError:
            continue
        if any(c in olds for c in '"\\') or any(c in news for c in '"\\'):
            continue
        asciz['.asciz "%s"' % olds] = ('.asciz "%s"' % news, old)
    return renames, asciz


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    args = sys.argv[1:]
    plan_path = None
    positional = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--plan":
            if i + 1 >= len(args):
                print("sanitize_phoenix_strings: --plan needs a file path")
                return 2
            plan_path = args[i + 1]
            i += 2
            continue
        if a.startswith("--plan="):
            plan_path = a.split("=", 1)[1]
            i += 1
            continue
        positional.append(a)
        i += 1
    path = positional[0] if positional else os.path.join(here, "..", "src", "data", "rdata.s")
    try:
        plan = _load_plan(plan_path)
    except Exception as e:
        print("sanitize_phoenix_strings: cannot read plan %s: %s" % (plan_path, e))
        return 2
    renames, asciz_renames = _build_renames(plan)

    with open(path, "r", encoding="utf-8", newline="") as f:
        lines = f.read().split("\n")

    replaced = {k.decode("latin-1"): 0 for k in renames}

    # plain string constants (one .asciz line each)
    for i, line in enumerate(lines):
        stripped = line.strip()
        hit = asciz_renames.get(stripped)
        if hit is not None:
            new_line, old = hit
            lines[i] = line.replace(stripped, new_line)
            replaced[old.decode("latin-1")] += 1

    # contiguous .byte runs (embedded class-file byte arrays / raw data)
    # Longer old strings win when two candidates overlap at the same offset.
    i = 0
    n = len(lines)
    ordered = sorted(renames.items(), key=lambda kv: (-len(kv[0]), kv[0]))
    while i < n:
        if not lines[i].startswith(".byte "):
            i += 1
            continue
        start = i
        while i < n and lines[i].startswith(".byte "):
            i += 1
        end = i  # exclusive
        data = bytearray()
        parsed = []
        for li in range(start, end):
            body = lines[li][len(".byte "):].rstrip("\r")
            toks = body.split(",")
            vals = []
            for tok in toks:
                v = int(tok.strip(), 16)
                vals.append(v)
                data.append(v)
            parsed.append((li, vals))
        raw = bytes(data)
        matches = []
        for old, new in ordered:
            pos = 0
            while True:
                idx = raw.find(old, pos)
                if idx < 0:
                    break
                matches.append((idx, len(old), old, new))
                pos = idx + len(old)
        if not matches:
            continue
        matches.sort(key=lambda m: (m[0], -m[1]))
        new_data = bytearray(data)
        cursor = 0
        changed = False
        for idx, ln, old, new in matches:
            if idx < cursor:
                continue
            new_data[idx:idx + ln] = new
            replaced[old.decode("latin-1")] += 1
            cursor = idx + ln
            changed = True
        if not changed:
            continue
        # write back only lines whose bytes differ
        offset = 0
        for li, vals in parsed:
            old_line = lines[li][len(".byte "):].rstrip("\r")
            if new_data[offset:offset + len(vals)] != bytes(vals):
                prefix = lines[li][: len(".byte ")]
                suffix = lines[li][len(".byte ") + len(old_line):]
                new_toks = ",".join("0x%02x" % b for b in new_data[offset:offset + len(vals)])
                lines[li] = prefix + new_toks + suffix
            offset += len(vals)
        # warn if any renamed literal is still present in this run
        for old, _new in ordered:
            if old in new_data:
                print("WARNING: byte run near line %d still contains %r" % (start + 1, old.decode("latin-1")))

    total = sum(replaced.values())
    if total:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("\n".join(lines))
    print("sanitize_phoenix_strings: %d replacement(s) %s" % (total, replaced))

    # verify none of the old names remain as .asciz literals
    # (symbol names such as str_slinky_handler are not emitted into the image and are harmless)
    watch = list(renames) + [w for w in EXTRA_WATCH if w not in renames]
    for line in lines:
        s = line.strip()
        if s.startswith(".asciz ") and '"' in s:
            lit = s[s.index('"') + 1:s.rindex('"')]
            b = lit.encode("utf-8").decode("unicode_escape").encode("latin1")
            for old in watch:
                if old in b:
                    print("WARNING: literal %r still present in %s" % (old.decode("latin-1"), s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
