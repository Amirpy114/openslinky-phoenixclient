#!/usr/bin/env python3
"""Create a clean source-only copy of the OpenSlinky repository (and optional zip).

Excludes build/dist/release folders, compiled binaries, caches, logs and backup files.
Usage:
  python tools/export_source.py --out ../OpenSlinky-GitHub --zip ../OpenSlinky-GitHub.zip
"""
import argparse
import fnmatch
import os
import shutil
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXCLUDE_DIRS = {
    'build', 'dist', 'release', '__pycache__', '.git', '.vs', '.idea', 'decrypted files',
    'export',
}
EXCLUDE_DIR_PREFIXES = ('build-', 'build_', 'cmake-build-')
EXCLUDE_FILE_PATTERNS = (
    '*.exe', '*.dll', '*.pdb', '*.obj', '*.lib', '*.o', '*.a', '*.so', '*.dmp', '*.map',
    '*.pyc', '*.pyo', '*.zip', '*.7z', '*.rar', '*.lnk', '*.log', '*.tmp',
    '*.bak', '*.bak-*', '*.orig', '*.old', '*.prev', '*~', '*.swp', 'Thumbs.db', 'desktop.ini',
)


def dir_excluded(name):
    low = name.lower()
    return low in EXCLUDE_DIRS or low.startswith(EXCLUDE_DIR_PREFIXES)


def _force_remove(func, path, _exc_info):
    try:
        os.chmod(path, 0o777)
    except Exception:
        pass
    func(path)


def remove_tree(path):
    """Delete path even when it contains read-only files (e.g. git objects)."""
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_force_remove)
    else:
        shutil.rmtree(path, onerror=_force_remove)


def file_excluded(name):
    low = name.lower()
    return any(fnmatch.fnmatch(low, pat.lower()) for pat in EXCLUDE_FILE_PATTERNS)


def collect(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not dir_excluded(d))
        for fn in sorted(filenames):
            if file_excluded(fn):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace('\\', '/')
            out.append((rel, full))
    return out


def main():
    ap = argparse.ArgumentParser(description='Create a clean source-only OpenSlinky export')
    ap.add_argument('--root', default=ROOT)
    ap.add_argument('--out', required=True)
    ap.add_argument('--zip', default='')
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    out = os.path.abspath(args.out)
    if out == root or root.startswith(out + os.sep):
        print('refusing to export into/over the repository root', file=sys.stderr)
        return 1
    if os.path.isdir(out):
        remove_tree(out)
    os.makedirs(out, exist_ok=True)
    files = collect(root)
    total = 0
    for rel, src in files:
        dst = os.path.join(out, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
        total += os.path.getsize(src)
    print('exported %d files (%.2f MB) to %s' % (len(files), total / 1048576.0, out))

    if args.zip:
        zp = os.path.abspath(args.zip)
        tmp = zp + '.tmp'
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for rel, src in files:
                z.write(src, rel)
        os.replace(tmp, zp)
        print('zip: %s (%d bytes)' % (zp, os.path.getsize(zp)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
