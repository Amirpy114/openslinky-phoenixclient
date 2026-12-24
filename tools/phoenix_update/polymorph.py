#!/usr/bin/env python3
"""Per-install polymorphism for the overlay DLL's sanitized identifiers.

Phoenix's watchdog fingerprints loaded modules by signatures (old Slinky
package/class/handler names), PE section prefixes and content markers.  The
default sanitized replacement tokens in ``src/data/rdata.s`` are shared by
every checkout, so once the watchdog learned one of those tokens every copy
of the overlay would match the same signature.

``randomize_rdata`` rewrites the three sanitized identifier tokens in
``src/data/rdata.s`` (their ``.asciz`` literals and the same names embedded in
class-file ``.byte`` arrays) to fresh same-length random identifiers on every
local build / update.  The C++ code looks the strings up through their labels
(``str_slinkyhooks13``, ``str_slinkychannelhandler``, ``str_slinky_handler``),
so only the identifier bytes change; the DLL layout, exported labels and all
behaviour stay identical.  Every system therefore gets its own DLL bytes and
its own runtime identifier strings while the guard still verifies that none
of the watchdog's extracted signatures or markers remain in the image.
"""
import os
import re
import secrets
import string

SLOTS = (
    ('hooks13', 'str_slinkyhooks13'),
    ('channel', 'str_slinkychannelhandler'),
    ('packet', 'str_slinky_handler'),
)

DEFAULT_TOKENS = {
    'hooks13': 'PhxHookBridge',
    'channel': 'ChannelBridgeHandler',
    'packet': 'phx_packet_hnd',
}

_ALPHABET = string.ascii_letters + string.digits
# Avoid leaking recognisable words in generated identifiers; watchdog tokens
# are checked as well so a random token can never itself look like a marker.
_FORBIDDEN_WORDS = (
    'slinky', 'phx', 'minecraft', 'mojang', 'hook', 'bridge', 'channel',
    'packet', 'handler', 'overlay', 'watchdog',
)


def _slot_regex(label):
    return re.compile(
        r'(?m)^(' + re.escape(label) + r':\r?\n\.asciz ")([^"\r\n]*)(")')


def read_slots(rdata_path):
    """Return the current ``{slot: token}`` values from rdata.s."""
    with open(rdata_path, 'r', encoding='utf-8', newline='') as f:
        text = f.read()
    out = {}
    for slot, label in SLOTS:
        m = _slot_regex(label).search(text)
        if m:
            out[slot] = m.group(2)
    return out


def _forbidden(rules):
    out = [w.lower() for w in _FORBIDDEN_WORDS]
    for s in (rules or {}).get('signatures') or []:
        if s:
            out.append(str(s).lower())
    for key in ('content_marker', 'section_prefix', 'filename_marker'):
        v = (rules or {}).get(key)
        if v:
            out.append(str(v).lower())
    return [x for x in out if x]


def _fresh_token(length, forbidden, avoid):
    for _ in range(2000):
        chars = [secrets.choice(string.ascii_letters)]
        chars.extend(secrets.choice(_ALPHABET) for _ in range(length - 1))
        tok = ''.join(chars)
        low = tok.lower()
        if tok in avoid:
            continue
        bad = False
        for f in forbidden:
            if f and (f in low or low in f):
                bad = True
                break
        if not bad:
            return tok
    raise RuntimeError('could not generate a clean %d-char polymorph token' % length)


def _rewrite_asciz(lines, replacements):
    """Replace exact ``.asciz "<old>"`` payloads, preserving indentation/EOL."""
    changed = 0
    for i, line in enumerate(lines):
        cr = '\r' if line.endswith('\r') else ''
        body = line[:-1] if cr else line
        stripped = body.strip()
        if not (stripped.startswith('.asciz "') and stripped.endswith('"')):
            continue
        old = stripped[len('.asciz "'):-1]
        new = replacements.get(old)
        if new is None or new == old:
            continue
        indent = body[:len(body) - len(body.lstrip())]
        lines[i] = indent + '.asciz "' + new + '"' + cr
        changed += 1
    return changed


def _rewrite_byte_runs(lines, replacements):
    """Rewrite same-length identifiers inside contiguous ``.byte`` runs.

    The embedded hook-installer and bridge Java class files live in ``.byte``
    runs; their internal class names must stay equal to the ``.asciz`` strings
    passed to JNI DefineClass, so both representations are polymorphic
    together.  Only the individual hex byte columns whose values change are
    rewritten, keeping line count and layout intact.
    """
    pairs = [(old.encode('latin-1'), new.encode('latin-1'))
             for old, new in replacements.items()
             if old and new and len(old) == len(new) and old != new]
    changed_runs = 0
    changed_occurrences = 0
    i = 0
    n = len(lines)
    while i < n:
        if not lines[i].startswith('.byte '):
            i += 1
            continue
        start = i
        while i < n and lines[i].startswith('.byte '):
            i += 1
        parsed = []
        data = bytearray()
        for li in range(start, i):
            line = lines[li]
            cr = '\r' if line.endswith('\r') else ''
            body = line[len('.byte '):-1] if cr else line[len('.byte '):]
            vals = [int(tok.strip(), 16) for tok in body.split(',') if tok.strip()]
            parsed.append((li, vals, cr))
            data.extend(vals)
        raw = bytes(data)
        new_data = bytearray(data)
        run_hits = 0
        for old, new in pairs:
            count = raw.count(old)
            run_hits += count
            if count:
                new_data = bytearray(bytes(new_data).replace(old, new))
        if not run_hits:
            continue
        changed_runs += 1
        changed_occurrences += run_hits
        offset = 0
        for li, vals, cr in parsed:
            old_slice = bytes(data[offset:offset + len(vals)])
            new_slice = bytes(new_data[offset:offset + len(vals)])
            if new_slice != old_slice:
                original = lines[li]
                prefix = original[:len('.byte ')]
                new_body = ','.join('0x%02x' % b for b in new_slice)
                lines[li] = prefix + new_body + (original[-1:] if cr else '')
            offset += len(vals)
    return changed_runs, changed_occurrences


def randomize_rdata(rdata_path, rules=None, log=None):
    """Rewrite the three sanitized identifiers to fresh random tokens.

    Returns ``{slot: new_token}`` (empty if rdata.s / labels are missing).
    Tokens keep the original length, so the assembled data layout is
    unchanged; every byte of the token itself is regenerated in both the
    ``.asciz`` literals and embedded class-file byte arrays.
    """
    if not rdata_path or not os.path.isfile(rdata_path):
        if log:
            log('polymorph skipped: rdata.s missing')
        return {}
    with open(rdata_path, 'r', encoding='utf-8', newline='') as f:
        text = f.read()

    slots = []
    for slot, label in SLOTS:
        m = _slot_regex(label).search(text)
        if not m:
            if log:
                log('polymorph: label %s missing in rdata.s' % label)
            continue
        slots.append((slot, label, m.group(2)))
    if not slots:
        if log:
            log('polymorph: no sanitized identifier slots found; rdata.s unchanged')
        return {}

    forbidden = _forbidden(rules)
    # New tokens must differ from every current token, every legacy default
    # and each other so replacements can never cascade.
    avoid = set(old for _slot, _label, old in slots)
    for slot, _id in SLOTS:
        if slot in DEFAULT_TOKENS:
            avoid.add(DEFAULT_TOKENS[slot])
    new_tokens = {}
    for slot, label, old in slots:
        # Keep the exact original byte length: the data block has fixed
        # offsets and pointers into neighbouring strings.
        new = _fresh_token(len(old), forbidden, avoid)
        new_tokens[slot] = new
        avoid.add(new)

    # Build old->new replacements for both the current label token and the
    # legacy neutral default (repairs sources where a class file still holds
    # the default while the .asciz was already regenerated).
    replacements = {}
    for slot, label, old in slots:
        new = new_tokens[slot]
        replacements[old] = new
        default = DEFAULT_TOKENS.get(slot)
        if default and default != old:
            replacements[default] = new

    lines = text.split('\n')
    asciz_changed = _rewrite_asciz(lines, replacements)
    byte_runs, byte_hits = _rewrite_byte_runs(lines, replacements)
    new_text = '\n'.join(lines)

    tmp = rdata_path + '.poly.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='') as f:
        f.write(new_text)
    os.replace(tmp, rdata_path)
    if log:
        log('polymorph: %d identifier(s) regenerated (unique per install); '
            'updated %d .asciz line(s), %d byte run(s) (%d embedded occurrence(s))'
            % (len(new_tokens), asciz_changed, byte_runs, byte_hits))
    return new_tokens


if __name__ == '__main__':
    import argparse
    import json
    import sys
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('rdata', nargs='?',
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         '..', '..', 'src', 'data', 'rdata.s'))
    ap.add_argument('--rules', default='', help='watchdog.json rules to avoid')
    ns = ap.parse_args()
    rules = {}
    if ns.rules and os.path.isfile(ns.rules):
        with open(ns.rules, 'r', encoding='utf-8') as f:
            rules = json.load(f).get('rules', {})
    tokens = randomize_rdata(ns.rdata, rules, log=print)
    print('tokens:', len(tokens))
    sys.exit(0 if tokens else 1)
