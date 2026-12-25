#!/usr/bin/env python3
"""Automatic Phoenix 1.8.9 update pipeline for OpenSlinky (variant 2).

Run automatically by the Phoenix launcher before a new game process is
started.  It compares the SHA-256 of Phoenix's client.jar with the baseline the
shipped phx_overlay.dll / sources were built for.  When the jar changed it

  1. parses the new jar,
  2. recovers the Phoenix anti-injection watchdog rules from the new jar
     (filename/section markers, signature strings, threshold, known-file
     hashes, scan window, scheduler period) and plans same-length renames for
     any newly flagged signature strings in src/data/rdata.s,
  3. remaps classes / methods / fields from the baseline snapshot,
  4. rewrites the loader, the variant-2 hook tables and the bridge lines,
  5. verifies every translated lookup and hook site against the new jar,
  6. inside one FileTransaction backup: writes the translated sources,
     sanitizes/polymorphs rdata.s, refreshes the content marker header,
     baseline snapshot, watchdog.json and the versioned mappings.json registry,
  7. rebuilds the DLL (protected release build when configured) and verifies
     the built overlay against every watchdog rule (deploy file name,
     PE sections, known-file hash, decrypted-image signature scan); on a
     conflict every file above is rolled back and the existing DLL is kept,
  8. commits the transaction and deploys the DLL as phx_overlay.dll (or a
     marker-safe fallback name recorded in overlay_name.txt) next to the launcher,
  9. rebuilds the standalone SlinkyPhoenix.exe with the freshly built DLL,
     baseline and mapping registry embedded (or writes SlinkyPhoenix.exe.new
     beside a running copy, which the app swaps in and relaunches), refreshes
     the deployed update tools, and refreshes the portable zip when present.
     Every outcome is recorded in mapping_state.json in the state directory.

The standalone app itself runs this pipeline automatically before launching
the game whenever the installed Phoenix client.jar no longer matches the
baseline embedded in the app executable.

If anything fails the sources are rolled back and the existing DLL stays in
place, so the game can still be started (with a warning in the update log).

Exit codes: 0 = up to date or updated, 10 = --check found an update pending,
3 = unsupported Minecraft/loader version (fail gracefully, existing DLL kept),
1 = update failed (sources/baseline rolled back, existing DLL kept).
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import make_baseline as mb  # noqa: E402
import mappings  # noqa: E402
import polymorph  # noqa: E402
import remap  # noqa: E402
import watchdog_guard as wg  # noqa: E402

CHECK_UPDATE_PENDING = 10


class Logger:
    def __init__(self, path, quiet=False):
        self.path = path
        self.quiet = quiet
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        except Exception:
            pass

    def __call__(self, msg, echo=True):
        line = '[phx-update %s] %s' % (time.strftime('%H:%M:%S'), msg)
        try:
            with open(self.path, 'a', encoding='utf-8') as f:
                f.write('[%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg))
        except Exception:
            pass
        if echo and not self.quiet:
            print('[phx-update] ' + msg, flush=True)


def default_source_root():
    env = os.environ.get('SLINKY_SOURCE_ROOT')
    if env and os.path.isfile(os.path.join(env, 'CMakeLists.txt')):
        return os.path.normpath(env)
    cand = os.path.normpath(os.path.join(HERE, '..', '..'))
    if os.path.isfile(os.path.join(cand, 'CMakeLists.txt')):
        return cand
    for p in (os.path.join(HERE, 'source_root.txt'), os.path.join(HERE, '..', 'source_root.txt')):
        if os.path.isfile(p):
            try:
                v = open(p, 'r', encoding='utf-8').read().strip()
            except Exception:
                v = ''
            if not v:
                continue
            if not os.path.isabs(v):
                # source_root.txt is written relative to the deploy folder that
                # holds tools\phoenix_update; resolve it against that folder.
                base = os.path.dirname(os.path.dirname(p)) \
                    if os.path.basename(os.path.dirname(p)).lower() == 'tools' \
                    else os.path.dirname(p)
                v = os.path.normpath(os.path.join(base, v))
            if os.path.isfile(os.path.join(v, 'CMakeLists.txt')):
                return os.path.normpath(v)
    return cand


def read_text(path):
    with open(path, 'r', encoding='utf-8') as f:
        return f.read()


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    os.replace(tmp, path)


def load_overrides(update_dir):
    p = os.path.join(update_dir, 'overrides.json')
    if os.path.isfile(p):
        try:
            with open(p, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _dir_of(tool):
    return os.path.dirname(os.path.abspath(tool)) if tool else None


def find_toolchain():
    """Locate cmake / ninja / LLVM tools without hardcoded user paths."""
    home = os.path.expanduser('~')
    pf = os.environ.get('ProgramFiles', r'C:\Program Files')
    pf86 = os.environ.get('ProgramFiles(x86)', '')
    found = {'extra_path': []}

    def add_dir(d):
        if d and os.path.isdir(d) and d not in found['extra_path']:
            found['extra_path'].append(d)

    def find(names, candidates):
        for n in names:
            w = shutil.which(n)
            if w:
                return w
        for c in candidates:
            if c and os.path.isfile(c):
                return c
        return None

    cmake = find(['cmake'], [
        os.environ.get('SLINKY_CMAKE'),
        os.path.join(pf, 'CMake', 'bin', 'cmake.exe'),
        os.path.join(home, 'Tools', 'cmake', 'bin', 'cmake.exe'),
        os.path.join(home, '.local', 'bin', 'cmake.exe'),
    ])
    ninja = find(['ninja'], [
        os.environ.get('SLINKY_NINJA'),
        os.path.join(home, 'Tools', 'ninja', 'ninja.exe'),
        os.path.join(pf, 'Ninja', 'ninja.exe'),
    ])
    clang = find(['clang', 'clang.exe'], [
        os.environ.get('SLINKY_CLANG'),
        os.path.join(pf, 'LLVM', 'bin', 'clang.exe'),
        os.path.join(home, 'Tools', 'llvm', 'bin', 'clang.exe'),
    ])
    for t in (cmake, ninja, clang):
        add_dir(_dir_of(t))
    for n in ('clang-cl', 'lld-link', 'llvm-dlltool', 'llvm-mt', 'llvm-lib', 'llvm-rc', 'llvm-ar'):
        t = find([n], [os.path.join(pf, 'LLVM', 'bin', n + '.exe')])
        if t:
            add_dir(_dir_of(t))
    found.update(cmake=cmake, ninja=ninja, clang=clang)
    return found


def release_available(source_root):
    """True when this source tree has a configured protected release build dir."""
    bdir = os.path.join(source_root, 'build-release')
    cache = os.path.join(bdir, 'CMakeCache.txt')
    if not os.path.isfile(os.path.join(bdir, 'build.ninja')) or not os.path.isfile(cache):
        return False
    try:
        txt = read_text(cache)
    except Exception:
        return False
    return 'SLINKY_RELEASE:BOOL=ON' in txt


def build_dll(source_root, log, extra_path=None, timeout=1800, release=False):
    tc = find_toolchain()
    cmake = tc.get('cmake')
    if not cmake:
        log('cmake not found (looked on PATH, Program Files, ~/Tools); cannot rebuild')
        return False, ''
    env = dict(os.environ)
    dirs = []
    for d in (tc.get('extra_path') or []):
        if d and d not in dirs:
            dirs.append(d)
    if extra_path:
        for d in extra_path:
            if d and os.path.isdir(d) and d not in dirs:
                dirs.append(d)
    env['PATH'] = os.pathsep.join(dirs + [env.get('PATH', '')])
    build_name = 'build-release' if release else 'build'
    build_dir = os.path.join(source_root, build_name)
    if not os.path.isfile(os.path.join(build_dir, 'build.ninja')) and \
       not os.path.isfile(os.path.join(build_dir, 'CMakeCache.txt')):
        log('configuring %s ...' % build_name)
        cmd = [cmake, '-S', source_root, '-B', build_dir, '-G', 'Ninja',
               '-DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-windows-clang-cl.cmake',
               '-DCMAKE_BUILD_TYPE=Debug']
        if release:
            cmd.append('-DSLINKY_RELEASE=ON')
        try:
            r = subprocess.run(cmd, cwd=source_root, env=env, capture_output=True, text=True,
                               errors='replace', timeout=timeout)
        except Exception as e:
            log('cmake configure failed: %s' % e)
            return False, ''
        if r.returncode != 0:
            log('cmake configure failed (exit %d):\n%s' % (r.returncode, (r.stdout + r.stderr)[-3000:]))
            return False, ''
    log('building slinky.dll (%s) ...' % build_name)
    t = time.time()
    try:
        r = subprocess.run([cmake, '--build', build_dir], cwd=source_root, env=env,
                           capture_output=True, text=True, errors='replace', timeout=timeout)
    except Exception as e:
        log('build failed to start: %s' % e)
        return False, ''
    out = (r.stdout or '') + (r.stderr or '')
    if r.returncode != 0:
        tail = '\n'.join(out.splitlines()[-40:])
        log('build failed (exit %d) after %.1fs:\n%s' % (r.returncode, time.time() - t, tail))
        return False, out
    log('build finished in %.1fs' % (time.time() - t))
    return True, out


def protect_release_binary(source_root, log, rules=None):
    """Run tools/protect_release.py on the fresh release DLL; return the protected path."""
    script = os.path.join(source_root, 'tools', 'protect_release.py')
    dll = os.path.join(source_root, 'build-release', 'slinky.dll')
    mp = os.path.join(source_root, 'build-release', 'slinky.map')
    out = os.path.join(source_root, 'build-release', 'slinky.protected.dll')
    plain = os.path.join(source_root, 'build-release', 'slinky.plain.dll')
    if not (os.path.isfile(script) and os.path.isfile(dll) and os.path.isfile(mp)):
        log('protect_release.py / release dll / map missing; cannot package protected build')
        return None
    cmd = [sys.executable, script, '--dll', dll, '--map', mp, '--out', out,
           '--plain', plain]
    if rules:
        marker = rules.get('content_marker') or ''
        if marker:
            cmd += ['--forbid-marker', str(marker)]
        for sig in rules.get('signatures') or []:
            if sig:
                cmd += ['--forbid', str(sig)]
    try:
        r = subprocess.run(cmd, cwd=source_root, capture_output=True, text=True,
                           errors='replace', timeout=600)
    except Exception as e:
        log('protect_release.py failed to start: %s' % e)
        return None
    if r.returncode != 0 or not os.path.isfile(out):
        log('protect_release.py failed (exit %d):\n%s' % (r.returncode, (r.stdout + r.stderr)[-2000:]))
        return None
    log('protected release build ready: %s' % out)
    return out


def deploy_binary(source_root, deploy_dir, log, src_dll=None, include_pdb=True,
                  deploy_name='phx_overlay.dll'):
    dll = src_dll or os.path.join(source_root, 'build', 'slinky.dll')
    pdb = os.path.join(source_root, 'build', 'slinky.pdb')
    if not os.path.isfile(dll):
        log('built DLL missing: %s' % dll)
        return False
    os.makedirs(deploy_dir, exist_ok=True)
    targets = [(deploy_name, dll)]
    if include_pdb:
        targets.append((os.path.splitext(deploy_name)[0] + '.pdb', pdb))
    for name, src in targets:
        if not os.path.isfile(src):
            if name.endswith('.pdb'):
                continue
            return False
        dst = os.path.join(deploy_dir, name)
        ok = False
        last = None
        for attempt in range(4):
            try:
                tmp = dst + '.tmp'
                shutil.copy2(src, tmp)
                os.replace(tmp, dst)
                ok = True
                break
            except Exception as e:
                last = e
                # a running game may hold the DLL open: keep a .new copy and retry next launch
                time.sleep(0.7)
        if not ok:
            try:
                shutil.copy2(src, dst + '.new')
            except Exception:
                pass
            log('could not deploy %s (%s); wrote .new copy instead' % (name, last))
            return False
    # Record the deployed DLL name for the launcher.  For the default name the
    # file is removed so a portable folder stays clean.
    name_file = os.path.join(deploy_dir, 'overlay_name.txt')
    try:
        if deploy_name == 'phx_overlay.dll':
            if os.path.isfile(name_file):
                os.remove(name_file)
        else:
            tmp = name_file + '.tmp'
            with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
                f.write(deploy_name + '\n')
            os.replace(tmp, name_file)
    except Exception as e:
        log('WARNING: could not update overlay_name.txt in %s: %s' % (deploy_dir, e))
    log('deployed %s to %s' % (deploy_name, deploy_dir))
    return True


def _copy_resilient(src, dst, log, label='copy'):
    """Copy src to dst via temp+replace; if dst is locked write dst+'.new'."""
    parent = os.path.dirname(dst)
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        tmp = dst + '.tmp'
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
        return True, dst
    except Exception as e:
        try:
            if os.path.isfile(dst + '.tmp'):
                os.remove(dst + '.tmp')
        except Exception:
            pass
        try:
            new = dst + '.new'
            shutil.copy2(src, new)
            log('%s: %s is locked (%s); wrote %s' % (label, dst, e, new))
            return True, new
        except Exception as e2:
            log('%s: failed to copy %s -> %s: %s' % (label, src, dst, e2))
            return False, None


def _build_app_binary(source_root, log, dll_path, timeout=600):
    """Rebuild app/SlinkyPhoenix.exe with dll_path, baseline and mappings embedded."""
    app_dir = os.path.join(source_root, 'app')
    cmd_path = os.path.join(app_dir, 'build.cmd')
    cs_path = os.path.join(app_dir, 'SlinkyPhoenix.cs')
    if not (os.path.isfile(cmd_path) and os.path.isfile(cs_path)):
        log('app build skipped: app/build.cmd or app/SlinkyPhoenix.cs missing')
        return None
    if not dll_path or not os.path.isfile(dll_path):
        log('app build skipped: built DLL missing')
        return None
    src_update_dir = os.path.join(source_root, 'tools', 'phoenix_update')
    if os.path.isfile(os.path.join(src_update_dir, 'baseline.json')):
        try:
            mappings.ensure_registry(src_update_dir)
        except Exception as e:
            log('app build skipped: mapping registry unusable in %s: %s' % (src_update_dir, e))
            return None
    out = os.path.join(app_dir, 'SlinkyPhoenix.build.exe')
    try:
        if os.path.isfile(out):
            os.remove(out)
    except Exception:
        pass
    try:
        r = subprocess.run(['cmd.exe', '/c', cmd_path, dll_path, out], cwd=app_dir,
                           capture_output=True, text=True, errors='replace', timeout=timeout)
    except Exception as e:
        log('app build failed to start: %s' % e)
        return None
    if r.returncode != 0 or not os.path.isfile(out):
        tail = ((r.stdout or '') + (r.stderr or '')).strip().splitlines()[-20:]
        log('app build failed (exit %d): %s' % (r.returncode, ' | '.join(tail)))
        return None
    log('app built with embedded DLL (%d bytes)' % os.path.getsize(out))
    return out


def rebuild_app(source_root, log, dll_path, deploy_dirs):
    """Embed the fresh DLL + baseline in SlinkyPhoenix.exe and refresh copies."""
    built = _build_app_binary(source_root, log, dll_path)
    if not built:
        return False
    targets = []

    def add(p):
        p = os.path.abspath(p)
        if p not in targets:
            targets.append(p)

    add(os.path.join(source_root, 'app', 'SlinkyPhoenix.exe'))
    rel_target = os.path.join(source_root, 'release', 'SlinkyPhoenix.exe')
    if os.path.isdir(os.path.dirname(rel_target)):
        add(rel_target)
    dist_target = os.path.join(source_root, 'dist', 'SlinkyPhoenix', 'SlinkyPhoenix.exe')
    if os.path.isdir(os.path.dirname(dist_target)):
        add(dist_target)
    for d in deploy_dirs or []:
        if d:
            add(os.path.join(d, 'SlinkyPhoenix.exe'))
    all_ok = True
    for target in targets:
        ok, where = _copy_resilient(built, target, log, 'app')
        if ok:
            suffix = ' (new pending)' if where != target else ''
            log('app updated: %s%s' % (target, suffix))
        all_ok &= ok
    try:
        os.remove(built)
    except Exception:
        pass
    return all_ok


def refresh_deploy_tools(source_root, deploy_dirs, log):
    """Keep the update pipeline copy inside each deploy folder in sync."""
    src = os.path.join(source_root, 'tools', 'phoenix_update')
    if not os.path.isdir(src):
        return
    names = []
    for fn in sorted(os.listdir(src)):
        if fn == '__pycache__' or fn.endswith('.pyc'):
            continue
        fp = os.path.join(src, fn)
        if os.path.isfile(fp):
            names.append(fn)
    changed = 0
    for d in deploy_dirs or []:
        if not d or not os.path.isdir(d):
            continue
        dst_dir = os.path.join(d, 'tools', 'phoenix_update')
        try:
            os.makedirs(dst_dir, exist_ok=True)
        except Exception as e:
            log('WARNING: cannot create %s: %s' % (dst_dir, e))
            continue
        for fn in names:
            ok, _ = _copy_resilient(os.path.join(src, fn), os.path.join(dst_dir, fn), log, 'tools')
            if ok:
                changed += 1
        try:
            # Prefer a path relative to the deploy folder so portable copies do
            # not embed a user-specific absolute path; fall back to absolute
            # only when the source tree lives on another drive.
            try:
                rel = os.path.relpath(source_root, d)
                val = rel if not os.path.isabs(rel) else os.path.normpath(source_root)
            except Exception:
                val = os.path.normpath(source_root)
            write_text(os.path.join(d, 'tools', 'source_root.txt'), val + '\n')
        except Exception as e:
            log('WARNING: could not write source_root.txt in %s: %s' % (d, e))
    log('deploy tools refreshed (%d file(s))' % changed)


def package_portable(deploy_dirs, log):
    """Refresh <deploy_dir>-portable.zip (or Desktop/SlinkyPhoenix.zip) after an update."""
    for d in deploy_dirs or []:
        if not d:
            continue
        d = os.path.abspath(d)
        if not os.path.isdir(d):
            continue
        root_name = os.path.basename(d.rstrip('\\/'))
        parent = os.path.dirname(d.rstrip('\\/'))
        if os.path.basename(parent).lower() == 'desktop':
            target = os.path.join(parent, root_name + '.zip')
        else:
            target = os.path.join(parent, root_name + '-portable.zip')
        skip_ext = ('.pdb', '.pyc', '.tmp', '.new')
        skip_dir = ('__pycache__',)
        files = []
        for dp, dn, fn in os.walk(d):
            dn[:] = sorted(x for x in dn if x not in skip_dir)
            for f in sorted(fn):
                if f.lower().endswith(skip_ext) or f.startswith('.'):
                    continue
                full = os.path.join(dp, f)
                rel = os.path.relpath(full, d).replace('\\', '/')
                files.append((rel, full))
        try:
            tmp = target + '.tmp'
            with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
                for rel, full in files:
                    z.write(full, root_name + '/' + rel)
            os.replace(tmp, target)
            log('portable zip refreshed: %s (%d files)' % (target, len(files)))
        except Exception as e:
            log('WARNING: portable zip failed for %s: %s' % (target, e))


def _rel_backup(source_root, update_dir, files, backup_dir):
    for f in files:
        if os.path.isfile(f):
            rel = os.path.relpath(f, source_root)
            dst = os.path.join(backup_dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(f, dst)


def _restore_backup(source_root, backup_dir, files, remove_missing=None):
    for f in files:
        rel = os.path.relpath(f, source_root)
        src = os.path.join(backup_dir, rel)
        if os.path.isfile(src):
            shutil.copy2(src, f)
    for f in remove_missing or []:
        try:
            if os.path.isfile(f):
                os.remove(f)
        except Exception:
            pass


class FileTransaction:
    """Back up a set of files before a multi-file update and restore them on failure.

    Every file in the update (translated sources, Bridge metadata, rdata
    sanitization/polymorph, baseline snapshot, watchdog rules and the mapping
    registry) is covered by one transaction, so any exception or failed
    verification leaves the tree byte-for-byte as it was.  Files that did not
    exist before the transaction are removed again on rollback.
    """

    def __init__(self, source_root, backup_dir, files):
        self.source_root = os.path.abspath(source_root)
        self.backup_dir = os.path.abspath(backup_dir)
        self.files = []
        seen = set()
        for f in files:
            n = os.path.abspath(f)
            if n not in seen:
                seen.add(n)
                self.files.append(n)
        self.missing_before = set()
        self.active = False
        self.committed = False

    def _rel(self, path):
        rel = os.path.relpath(path, self.source_root)
        if os.path.isabs(rel) or rel.startswith('..'):
            digest = hashlib.sha1(path.encode('utf-8', 'replace')).hexdigest()[:12]
            rel = os.path.join('_external', digest + '_' + os.path.basename(path))
        return rel

    def begin(self):
        for f in self.files:
            dst = os.path.join(self.backup_dir, self._rel(f))
            if os.path.isfile(f):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(f, dst)
            else:
                self.missing_before.add(f)
        self.active = True
        return self

    def rollback(self, log=None):
        if not self.active:
            return True
        ok = True
        for f in self.files:
            src = os.path.join(self.backup_dir, self._rel(f))
            try:
                if os.path.isfile(src):
                    os.makedirs(os.path.dirname(f), exist_ok=True)
                    shutil.copy2(src, f)
                elif f in self.missing_before and os.path.isfile(f):
                    os.remove(f)
            except Exception as e:
                ok = False
                if log:
                    log('rollback: could not restore %s: %s' % (f, e))
        self.active = False
        return ok

    def commit(self):
        self.active = False
        self.committed = True


def summarize_problems(probs, limit=40):
    out = []
    for p in probs[:limit]:
        out.append('  ' + ' | '.join(str(x) for x in p))
    if len(probs) > limit:
        out.append('  ... and %d more' % (len(probs) - limit))
    return '\n'.join(out)


def run(args, log):
    source_root = os.path.normpath(args.source_root or default_source_root())
    update_dir = os.path.join(source_root, 'tools', 'phoenix_update')
    if not os.path.isfile(os.path.join(update_dir, 'baseline.dat.gz')):
        update_dir = HERE
    base_json = os.path.join(update_dir, 'baseline.json')
    base_dat = os.path.join(update_dir, 'baseline.dat.gz')
    if not os.path.isfile(base_dat):
        log('baseline.dat.gz missing in %s' % update_dir)
        mappings.record_state('error', 'baseline.dat.gz missing in %s' % update_dir)
        return 1

    jar_path = args.jar or mb.find_phoenix_jar()
    if not jar_path or not os.path.isfile(jar_path):
        log('Phoenix client.jar not found; skipping update check')
        mappings.record_state('missing', 'Phoenix client.jar not found')
        return 0
    digest = mb.sha256_file(jar_path)
    meta = remap.load_baseline_meta(base_json)
    old_digest = meta.get('jar_sha256', '')
    old_label = meta.get('label', '')

    # ---- version detection + versioned mapping selection ----
    try:
        registry, reg_changed = mappings.ensure_registry(update_dir)
        if reg_changed:
            log('mapping registry synced from baseline.json (%s)' % mappings.REGISTRY_NAME)
    except Exception as e:
        log('mapping registry unusable: %s' % e)
        mappings.record_state('error', 'mapping registry unusable: %s' % e)
        return 1
    detection = mappings.detect_installation(jar_path=jar_path, digest=digest)
    sel = mappings.select_mapping(registry, detection, update_dir)
    if sel['status'] == 'unsupported':
        log('UNSUPPORTED GAME VERSION: %s; existing DLL/sources left untouched' % sel['reason'])
        mappings.record_state('unsupported', sel['reason'], detection=detection, entry=sel.get('entry'))
        return mappings.EXIT_UNSUPPORTED
    if sel['status'] == 'error':
        log('mapping resolution failed: %s; existing DLL/sources left untouched' % sel['reason'])
        mappings.record_state('error', sel['reason'], detection=detection, entry=sel.get('entry'))
        return 1
    log('version detect: minecraft=%s loader=%s jar=%s mapping=%s (%s)' % (
        detection.get('minecraft_version') or 'unknown', detection.get('loader') or 'phoenix',
        digest[:12], sel.get('mapping_id') or '?', sel['status']))
    if digest == old_digest and not args.force:
        log('Phoenix jar up to date (%s)' % digest[:12])
        mappings.record_state('up_to_date', sel.get('reason', ''), detection=detection,
                              entry=sel.get('entry'))
        return 0
    if args.check:
        log('Phoenix jar changed: %s -> %s (auto-update will run on next start)' %
            (old_digest[:12] or '?', digest[:12]))
        mappings.record_state('update_pending', sel.get('reason', ''), detection=detection,
                              entry=sel.get('entry'))
        return CHECK_UPDATE_PENDING

    mc_version = ((detection.get('minecraft_version') or '').strip()
                  or (sel.get('entry') or {}).get('minecraft_version')
                  or mappings.DEFAULT_MC_VERSION)
    loader_version = (detection.get('loader_version') or '').strip()
    mappings.record_state('in_progress', 'planning remap to %s' % digest[:12],
                          detection=detection, entry=sel.get('entry'))

    loader_path = os.path.join(source_root, 'src', 'engine', 'gui', 'jni_ids_phoenix.cpp')
    if not os.path.isfile(os.path.join(source_root, 'CMakeLists.txt')) or not os.path.isfile(loader_path):
        log('source tree not found at %s; auto-update skipped, keeping existing DLL' % source_root)
        mappings.record_state('skipped', 'source tree not found at %s' % source_root,
                              detection=detection, entry=sel.get('entry'))
        return 0

    log('Phoenix update detected: %s -> %s (%s)' % (old_digest[:12] or '?', digest[:12], jar_path))
    new_jar = mb.parse_jar_cached(jar_path, digest, log=log)
    base = remap.load_baseline(base_dat)
    log('baseline snapshot: %d classes, new jar: %d classes' % (len(base), len(new_jar)))
    overrides = load_overrides(update_dir)

    # ---- recover the new Phoenix watchdog rules before touching sources ----
    wg_prev = wg.load_rules(update_dir)
    wg_rules = wg.extract_rules(new_jar)
    if wg_rules:
        wdiffs = wg.diff_rules(wg_prev, wg_rules)
        if wdiffs:
            log('watchdog rules changed: ' + '; '.join(wdiffs))
        else:
            log('watchdog rules unchanged')
    else:
        wg_rules = wg_prev
        log('WARNING: watchdog rules not found in new jar; reusing previous rules for sanitize/verify')
    log('watchdog: ' + wg.rules_summary(wg_rules))
    rdata = os.path.join(source_root, 'src', 'data', 'rdata.s')
    sanitize_plan = wg.plan_rdata_renames(rdata, wg_rules)
    if sanitize_plan:
        log('watchdog sanitize plan: %d signature string(s) to rename: %s' % (
            len(sanitize_plan), ', '.join(sorted(sanitize_plan))))
    will_build = not args.no_build
    will_polymorph = will_build and os.path.isfile(rdata)
    marker_path = wg.marker_header_path(source_root)
    marker_text = None
    if will_build:
        content_marker = wg_rules.get('content_marker') or ''
        if content_marker:
            try:
                if not wg.marker_header_matches(marker_path, content_marker):
                    marker_text = wg.render_marker_header(content_marker)
                    log('watchdog marker header: regenerating %s for content marker %r'
                        % (marker_path, content_marker))
            except Exception as e:
                log('WARNING: could not render watchdog marker header: %s' % e)

    clsmap, details, cprobs = remap.match_classes(base, new_jar, overrides)
    changed_cls = sum(1 for o, n in clsmap.items() if n and n != o and remap.is_obf(o))
    log('class matching: %d mapped (%d renamed), %d warnings' % (
        sum(1 for v in clsmap.values() if v), changed_cls,
        sum(1 for p in cprobs if p[0] == 'class-low-confidence')))
    methods, fields, mprobs = remap.build_member_maps(base, new_jar, clsmap, overrides)
    log('member maps: %d classes, %d warnings' % (len(methods), len(mprobs)))

    loader_path = os.path.join(source_root, 'src', 'engine', 'gui', 'jni_ids_phoenix.cpp')
    hooks_path = os.path.join(source_root, 'src', 'engine', 'jni', 'hook_tables.inc')
    loader_text = read_text(loader_path)
    hook_text = read_text(hooks_path)
    sites = mb.load_bridge(update_dir)
    bridge_files = sorted(set(e['file'] for e in sites))

    new_loader, lprobs, lstats = remap.translate_loader(loader_text, base, clsmap, methods, fields, overrides, new_jar)
    new_hooks, hprobs = remap.translate_hooks(hook_text, base, new_jar, clsmap, methods, fields, loader_text)
    bridge_texts, new_sites, bprobs = remap.translate_bridge_files(
        source_root, sites, base, clsmap, methods, fields)
    log('translated loader (%d classes, %d members, %d string pairs), hook table, %d bridge lines' % (
        lstats['classes'], lstats['members'], lstats['pairs'], len(sites)))

    hard = []
    warnings = []
    for p in cprobs:
        (warnings if p[0] == 'class-low-confidence' else hard).append(p)
    for p in mprobs:
        warnings.append(p)
    for p in lprobs + hprobs + bprobs:
        # any unresolved site/member translation is fatal: the rewritten source would not match
        hard.append(p)
    # seed classes (loader classes, hook table owners/targets, bridge classes) must be mapped
    # confidently; a low-confidence seed mapping is fatal even if verification below passes
    try:
        seeds = remap.collect_seed_classes(loader_text, hook_text, sites, base)
    except Exception:
        seeds = set()
    for s in sorted(seeds):
        if not remap.is_obf(s) or s not in base:
            continue
        d = details.get(s) or {}
        n = clsmap.get(s)
        if not n:
            hard.append(('seed-class-unmapped', s))
        elif d.get('how') == 'fallback':
            hard.append(('seed-class-low-confidence', s, n, d.get('score'), d.get('margin')))
        elif d.get('how') in ('confident', 'votes', 'ctx'):
            continue
        elif d.get('score', 0.0) < 0.90 and s != n:
            hard.append(('seed-class-low-confidence', s, n, d.get('score'), d.get('margin')))

    verrs = []
    verrs += [('loader',) + tuple(p) for p in remap.verify_loader(new_loader, new_jar)]
    verrs += [('hooks',) + tuple(p) for p in remap.verify_hooks(new_hooks, new_jar, new_loader)]
    verrs += [('bridge',) + tuple(p) for p in remap.verify_bridge_files(bridge_texts, new_sites, new_jar)]
    hard.extend(verrs)

    if warnings:
        log('warnings (%d):\n%s' % (len(warnings), summarize_problems(warnings, 25)))
    if hard:
        ts = time.strftime('%Y%m%d-%H%M%S')
        fail_dir = os.path.join(mb.state_dir(), 'failed', ts)
        os.makedirs(fail_dir, exist_ok=True)
        remap.dump_translation_report({
            'jar': jar_path, 'digest': digest,
            'hard': hard, 'warnings': warnings,
            'class_details': details,
        }, os.path.join(fail_dir, 'report.json'))
        write_text(os.path.join(fail_dir, 'jni_ids_phoenix.cpp'), new_loader)
        write_text(os.path.join(fail_dir, 'hook_tables.inc'), new_hooks)
        for rel, content in bridge_texts.items():
            write_text(os.path.join(fail_dir, rel.replace('/', '_')), content)
        log('AUTO-UPDATE ABORTED: %d hard error(s); existing DLL/sources left untouched' % len(hard))
        log(summarize_problems(hard, 40))
        log('details saved in %s' % fail_dir)
        mappings.record_state('aborted', '%d hard mapping/verification error(s)' % len(hard),
                              detection=detection, entry=sel.get('entry'),
                              extra={'backup_dir': '', 'failed_dir': fail_dir,
                                     'hard_errors': [list(map(str, p)) for p in hard[:20]],
                                     'warnings': len(warnings)})
        return 1

    # ---- backup, apply, sanitize, refresh baseline (one transaction) ----
    ts = time.strftime('%Y%m%d-%H%M%S')
    backup_dir = os.path.join(mb.state_dir(), 'backups', ts)
    changed_files = [loader_path, hooks_path, os.path.join(update_dir, 'bridge.json')] + \
                    [os.path.join(source_root, rel) for rel in bridge_files]
    if (sanitize_plan or will_polymorph) and os.path.isfile(rdata) and rdata not in changed_files:
        changed_files.append(rdata)
    if marker_text is not None and marker_path not in changed_files:
        changed_files.append(marker_path)
    baseline_files = [base_json, base_dat,
                      os.path.join(update_dir, 'watchdog.json'),
                      os.path.join(update_dir, mappings.REGISTRY_NAME)]
    txn = FileTransaction(source_root, backup_dir, changed_files + baseline_files)

    def fail_update(reason, rollback=True):
        if rollback:
            ok_rb = txn.rollback(log)
            log('rolling back source changes (backup: %s)%s' %
                (backup_dir, '' if ok_rb else ' [some files could not be restored]'))
            mappings.record_state('rolled_back', reason, detection=detection,
                                  entry=sel.get('entry'),
                                  extra={'backup_dir': backup_dir,
                                         'rollback_ok': bool(ok_rb)})
        else:
            mappings.record_state('failed', reason, detection=detection,
                                  entry=sel.get('entry'), extra={'backup_dir': backup_dir})
        return 1

    try:
        txn.begin()
    except Exception as e:
        log('could not create update backup in %s: %s' % (backup_dir, e))
        mappings.record_state('failed', 'backup failed: %s' % e, detection=detection,
                              entry=sel.get('entry'))
        return 1

    try:
        write_text(loader_path, new_loader)
        write_text(hooks_path, new_hooks)
        for rel, content in bridge_texts.items():
            # preserve bridge files' original line endings/newline content
            p = os.path.join(source_root, rel)
            tmp = p + '.tmp'
            with open(tmp, 'w', encoding='utf-8', newline='') as f:
                f.write(content)
            os.replace(tmp, p)
        mb.save_bridge(new_sites, update_dir)
        sanitize = os.path.join(source_root, 'tools', 'sanitize_phoenix_strings.py')
        if os.path.isfile(sanitize) and os.path.isfile(rdata):
            cmd = [sys.executable, sanitize, rdata]
            if sanitize_plan:
                plan_path = os.path.join(backup_dir, 'watchdog_plan.json')
                write_text(plan_path, json.dumps({'renames': sanitize_plan}, indent=1))
                cmd = [sys.executable, sanitize, '--plan', plan_path, rdata]
            r = subprocess.run(cmd, cwd=source_root, capture_output=True, text=True,
                               errors='replace')
            log('sanitize: ' + (r.stdout or r.stderr or '').strip().replace('\n', ' | '))
            if r.returncode != 0:
                raise RuntimeError('sanitize_phoenix_strings failed (exit %d): %s' % (
                    r.returncode, (r.stdout or r.stderr or '').strip()[-1500:]))
        if marker_text is not None:
            write_text(marker_path, marker_text)
        if will_polymorph:
            tokens = polymorph.randomize_rdata(rdata, wg_rules, log)
            if not tokens:
                log('WARNING: polymorph found no sanitized identifier slots in rdata.s')

        # ---- refresh baseline from the new jar + updated sources ----
        new_loader_text = read_text(loader_path)
        new_hook_text = read_text(hooks_path)
        snap = mb.make_snapshot(new_jar, new_loader_text, new_hook_text, new_sites)
        # --force on the same jar must not grow the historical label every run.
        label = old_label or 'unknown'
        if digest != old_digest:
            label += ' -> auto-remapped ' + datetime.datetime.now().strftime('%Y-%m-%d')
        wg.save_rules(update_dir, wg_rules, digest)
        new_meta = mb.write_baseline(update_dir, snap, jar_path, digest,
                                     os.path.getsize(jar_path), label,
                                     mc_version=mc_version, loader='phoenix',
                                     loader_version=loader_version)
        new_entry = mappings.register_active(update_dir, detection, baseline_meta=new_meta,
                                             loader_version=loader_version, label=label)
        new_mapping_id = new_entry.get('id', '')
        log('baseline updated: %d classes, jar %s, mapping %s' %
            (len(snap), digest[:12], new_mapping_id))
    except Exception as e:
        log('failed to write translated sources/baseline: %s' % e)
        return fail_update('apply failed: %s' % e)

    # ---- build + deploy ----
    deploy_dirs = []
    for d in (args.deploy_dir or []):
        if d:
            nd = os.path.normpath(d)
            if nd not in deploy_dirs:
                deploy_dirs.append(nd)
    # Keep the source tree's own install folder in sync as well when it exists,
    # so an auto-update launched from another copy (Desktop/portable/extracted
    # zip) never leaves dist\SlinkyPhoenix with stale DLL/app/baseline files.
    default_dist = os.path.normpath(os.path.join(source_root, 'dist', 'SlinkyPhoenix'))
    if not deploy_dirs:
        deploy_dirs.append(default_dist)
    elif os.path.isdir(default_dist) and default_dist not in deploy_dirs:
        deploy_dirs.append(default_dist)
    src_dll = None
    if not args.no_build:
        mode = args.build_mode or 'auto'
        if mode == 'release' and not release_available(source_root):
            log('release build requested but build-release is not configured; cannot build')
            return fail_update('release build directory not configured')
        use_release = (mode == 'release') or (mode == 'auto' and release_available(source_root))
        ok, _ = build_dll(source_root, log, extra_path=args.build_path, release=use_release)
        src_dll = os.path.join(source_root, 'build-release' if use_release else 'build', 'slinky.dll')
        if ok and use_release:
            protected = protect_release_binary(source_root, log, rules=wg_rules)
            if protected:
                src_dll = protected
            else:
                ok = False
        if not ok:
            return fail_update('DLL build failed')
        deploy_name = wg.safe_deploy_name(wg_rules, 'phx_overlay.dll')
        if deploy_name != 'phx_overlay.dll':
            log('watchdog: phx_overlay.dll matches filename marker %r; deploying as %s' % (
                wg_rules.get('filename_marker'), deploy_name))
        scan_path = os.path.join(source_root, 'build-release', 'slinky.plain.dll') \
            if use_release else src_dll
        runtime_module = wg.safe_runtime_path(wg_rules, deploy_name)
        okv, vprobs = wg.verify_overlay(src_dll, scan_path, wg_rules, deploy_name, log=log,
                                        module_path=runtime_module)
        if not okv:
            log('watchdog verify FAILED: ' + '; '.join(vprobs))
            log('rolling back source changes; existing deployed DLL stays untouched (backup: %s)'
                % backup_dir)
            return fail_update('overlay verification failed: ' + '; '.join(vprobs))
        if not args.no_deploy:
            for deploy_dir in list(deploy_dirs):
                if not deploy_binary(source_root, deploy_dir, log, src_dll=src_dll,
                                     include_pdb=not use_release, deploy_name=deploy_name):
                    log('WARNING: binary deploy failed for %s; built DLL is the new build' % deploy_dir)
                    # still refresh the baseline: the source tree matches the new jar
                    deploy_dirs = [d for d in deploy_dirs if d != deploy_dir]
        log('build mode: %s' % ('protected release' if use_release else 'debug'))
    else:
        log('--no-build set: skipping cmake build/deploy')

    # All source/baseline changes built and verified; the backup is retained
    # for manual recovery but is no longer needed for rollback.
    txn.commit()
    log('update transaction committed (mapping %s, backup: %s)' % (new_mapping_id, backup_dir))

    # ---- refresh standalone app (embedded new DLL + baseline), tools and zips ----
    if not args.no_build:
        if not args.no_app and src_dll:
            try:
                if not rebuild_app(source_root, log, src_dll,
                                   [] if args.no_deploy else deploy_dirs):
                    log('WARNING: automatic app rebuild/deploy incomplete; existing app kept')
            except Exception as e:
                log('WARNING: automatic app rebuild failed: %s' % e)
        if not args.no_deploy:
            try:
                refresh_deploy_tools(source_root, deploy_dirs, log)
                if not args.no_package:
                    package_portable(deploy_dirs, log)
            except Exception as e:
                log('WARNING: deploy tool sync/package failed: %s' % e)
    mappings.record_state('updated', 'mapping set %s committed for jar %s' % (new_mapping_id, digest[:12]),
                          mapping_id_=new_mapping_id, detection=detection,
                          entry=new_entry, extra={'backup_dir': backup_dir})
    log('AUTO-UPDATE DONE')
    return 0


def main():
    ap = argparse.ArgumentParser(description='Phoenix 1.8.9 auto-update pipeline')
    ap.add_argument('--source-root', default='')
    ap.add_argument('--deploy-dir', action='append', default=[],
                    help='copy the rebuilt phx_overlay.dll/.pdb here (repeatable; default: <source>/dist/SlinkyPhoenix)')
    ap.add_argument('--jar', default='')
    ap.add_argument('--check', action='store_true', help='only report whether the jar changed')
    ap.add_argument('--force', action='store_true', help='run even if the jar hash matches the baseline')
    ap.add_argument('--no-build', action='store_true')
    ap.add_argument('--no-deploy', action='store_true')
    ap.add_argument('--no-app', action='store_true',
                    help='do not rebuild/deploy SlinkyPhoenix.exe after the DLL build')
    ap.add_argument('--no-package', action='store_true',
                    help='do not refresh portable zip archives after deploy')
    ap.add_argument('--build-mode', choices=('auto', 'release', 'debug'), default='auto',
                    help='auto = protected build-release when configured, else build/ (default: auto)')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--build-path', action='append', default=[],
                    help='extra directories prepended to PATH for the build')
    args = ap.parse_args()
    try:
        log = Logger(os.path.join(mb.state_dir(), 'update.log'), quiet=args.quiet)
    except Exception:
        class _NullLog:
            def __call__(self, msg, echo=True):
                if echo:
                    print('[phx-update] ' + msg, flush=True)
        log = _NullLog()
    try:
        return run(args, log)
    except Exception as e:
        import traceback
        log('unexpected error: %s\n%s' % (e, traceback.format_exc()))
        try:
            mappings.record_state('exception', str(e))
        except Exception:
            pass
        return 1


if __name__ == '__main__':
    sys.exit(main())
