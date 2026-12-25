#!/usr/bin/env python3
"""Create / refresh the compact Phoenix baseline snapshot used by update.py.

The snapshot stores only the classes reachable from our Phoenix-specific
sources (loader classes, hook table owners/targets, bridge classes and their
supertypes / descriptor types), stripped of constant pools, gzip-compressed.
"""
import argparse
import datetime
import gzip
import hashlib
import json
import os
import pickle
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import remap  # noqa: E402


def appdata_dir():
    return os.environ.get('APPDATA') or os.path.expanduser('~')


def state_dir():
    base = os.environ.get('SLINKY_STATE_DIR')
    if not base:
        base = os.path.join(os.path.expanduser('~'), '.slinky', 'phoenix_update')
    os.makedirs(base, exist_ok=True)
    return base


def find_phoenix_jar():
    env = os.environ.get('SLINKY_PHOENIX_JAR')
    if env and os.path.isfile(env):
        return env
    root = os.path.join(appdata_dir(), 'PhoenixLauncher', 'instances')
    if not os.path.isdir(root):
        return None
    cands = []
    for inst in os.listdir(root):
        jar = os.path.join(root, inst, 'client', 'client.jar')
        if os.path.isfile(jar):
            cands.append((os.path.getmtime(jar), jar))
    if not cands:
        return None
    cands.sort(reverse=True)
    return cands[0][1]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_jar_cached(jar_path, digest=None, log=print):
    import bytecode
    digest = digest or sha256_file(jar_path)
    cache_dir = os.path.join(state_dir(), 'cache')
    os.makedirs(cache_dir, exist_ok=True)
    cache = os.path.join(cache_dir, 'v2-' + digest[:20] + '.pkl')
    if os.path.isfile(cache):
        try:
            with open(cache, 'rb') as f:
                data = pickle.load(f)
            if data:
                return data
        except Exception:
            pass
    log('parsing Phoenix jar (%s) ...' % os.path.basename(jar_path))
    t = time.time()
    data = bytecode.load_jar(jar_path)
    log('parsed %d classes in %.1fs' % (len(data), time.time() - t))
    try:
        with open(cache + '.tmp', 'wb') as f:
            pickle.dump(data, f, protocol=4)
        os.replace(cache + '.tmp', cache)
    except Exception:
        pass
    # prune cache older than the 2 newest jars
    try:
        files = sorted((os.path.getmtime(os.path.join(cache_dir, n)), os.path.join(cache_dir, n))
                       for n in os.listdir(cache_dir) if n.endswith('.pkl'))
        for _, p in files[:-2]:
            os.remove(p)
    except Exception:
        pass
    return data


def load_bridge(update_dir=HERE):
    with open(os.path.join(update_dir, 'bridge.json'), 'r', encoding='utf-8') as f:
        data = json.load(f)
    return data['sites']


def save_bridge(sites, update_dir=HERE):
    path = os.path.join(update_dir, 'bridge.json')
    old = {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            old = json.load(f)
    except Exception:
        pass
    comment = ('Phoenix 1.8.9 hand-written bridge lookups outside the generated loader and hook '
               'tables. The updater rewrites the quoted class/member literals on the anchored '
               'line and updates the \'class\' field to the new name.')
    data = {'_comment': comment, 'sites': sites}
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
    os.replace(tmp, path)


def read_sources(source_root):
    with open(os.path.join(source_root, 'src', 'engine', 'gui', 'jni_ids_phoenix.cpp'), 'r', encoding='utf-8') as f:
        loader = f.read()
    with open(os.path.join(source_root, 'src', 'engine', 'jni', 'hook_tables.inc'), 'r', encoding='utf-8') as f:
        hooks = f.read()
    return loader, hooks


def make_snapshot(jar, loader_text, hook_text, bridge_sites):
    return remap.make_baseline(jar, loader_text, hook_text, bridge_sites)


def write_baseline(update_dir, snapshot, jar_path, digest, size, label=None,
                   mc_version='1.8.9', loader='phoenix', loader_version=''):
    remap.save_baseline(os.path.join(update_dir, 'baseline.dat.gz'), snapshot)
    meta = {
        'schema': 1,
        'minecraft_version': mc_version or '1.8.9',
        'loader': loader or 'phoenix',
        'loader_version': loader_version or '',
        'jar_sha256': digest,
        'jar_size': size,
        'jar_name': os.path.basename(jar_path),
        'captured_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'label': label or '',
        'class_count': len(snapshot),
    }
    path = os.path.join(update_dir, 'baseline.json')
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(meta, f, indent=1)
        f.write('\n')
    os.replace(tmp, path)
    return meta


def main():
    ap = argparse.ArgumentParser(description='Create/refresh the Phoenix remap baseline snapshot')
    ap.add_argument('--jar', default='', help='path to Phoenix client.jar (default: auto-detect)')
    ap.add_argument('--source-root', default=os.path.normpath(os.path.join(HERE, '..', '..')))
    ap.add_argument('--update-dir', default=HERE)
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    jar_path = args.jar or find_phoenix_jar()
    if not jar_path or not os.path.isfile(jar_path):
        print('Phoenix client.jar not found')
        return 1
    digest = sha256_file(jar_path)
    jar = parse_jar_cached(jar_path, digest)
    loader_text, hook_text = read_sources(args.source_root)
    sites = load_bridge(args.update_dir)
    snap = make_snapshot(jar, loader_text, hook_text, sites)
    meta = write_baseline(args.update_dir, snap, jar_path, digest, os.path.getsize(jar_path), args.label)
    print('wrote baseline: %d classes, jar sha256 %s' % (len(snap), digest[:16]))
    print(json.dumps(meta, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
