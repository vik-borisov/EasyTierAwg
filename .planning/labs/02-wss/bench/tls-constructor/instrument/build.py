#!/usr/bin/env python3
"""Build the pinned ARM64 TLS-constructor observer using a private Rustls copy."""
import argparse
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[5]
WSS = REPO / '.planning/labs/02-wss'
PARENT = WSS / 'bench/first-byte/client-probe'
RUSTLS = Path('/Users/viborisov/.cargo/registry/src/-c6d0cf3731959a74/rustls-0.23.46')
PARENT_CORE = 'cd7369874c5cfcfabc8e81d0116aee26d3f295af05c24806b5ea715fa30ab19e'
PARENT_RECEIPT = 'cdf010bb290233a37aa04dd770875c2377519ab67cc51ea69825f724aeea0522'
STAGES = {
    'constructor': ('root', 0), 'hello_input': ('constructor', 1),
    'initial_key_share': ('constructor', 1), 'ech_state': ('constructor', 1),
    'hpke_setup': ('ech_state', 2), 'emit_client_hello': ('constructor', 1),
    'ech_hello': ('emit_client_hello', 2), 'hpke_seal': ('ech_hello', 3),
}

def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda: f.read(1024*1024), b''): h.update(data)
    return h.hexdigest()

def read(path): return json.loads(Path(path).read_text())
def write(path, value): Path(path).write_text(json.dumps(value, indent=2, sort_keys=True)+'\n')

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def validate(args):
    probe = load(PARENT/'build.py', 'parent_client_probe_builder')
    control = probe.load_builder()
    args.cargo_config = list(control.DEFAULT_CONFIGS)
    native = control.original_builder()
    probe.validate_parent(args, control, native)
    parent = read(PARENT/'build.json')
    if digest(PARENT/'build.json') != PARENT_RECEIPT or parent['executables']['easytier-core'] != PARENT_CORE:
        raise ValueError('client setup measurement parent differs')
    for path, expected in parent['patches_sha256'].items():
        if digest(WSS/path) != expected: raise ValueError('parent patch differs: '+path)
    if digest(PARENT/'build.py') != parent['builder_sha256']:
        raise ValueError('parent builder differs')
    os.environ['RUSTUP_TOOLCHAIN'] = control.RUST_TOOLCHAIN
    for exe in ('rustc', 'cargo'):
        if native.command(exe, '--version') != parent[exe]: raise ValueError(exe+' toolchain differs')
    if native.command(str(control.ZIG), 'version') != parent['zig']: raise ValueError('Zig differs')
    crate = REPO/'target/gsd02-backend/registry/rustls-0.23.46.crate'
    lock = (REPO/'target/dpi-phase2-build/client-setup-probe01/src/Cargo.lock').read_text()
    entry = re.search(r'name = "rustls"\nversion = "0\.23\.46"\nsource = [^\n]+\nchecksum = "([a-f0-9]+)"',lock)
    if not entry or digest(crate) != entry.group(1): raise ValueError('original Rustls crate checksum differs')
    files = {}
    with tarfile.open(crate,'r:gz') as archive:
        for member in archive.getmembers():
            if member.isdir(): continue
            if not member.isfile() or not member.name.startswith('rustls-0.23.46/'):
                raise ValueError('unexpected Rustls crate member')
            relative = member.name[len('rustls-0.23.46/'):]
            if '..' in Path(relative).parts or Path(relative).is_absolute(): raise ValueError('unsafe Rustls path')
            files[relative] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
    checksum = {'package':entry.group(1),'files':files,'archive_sha256':digest(crate)}
    for name, expected in files.items():
        if digest(RUSTLS/name) != expected: raise ValueError('Rustls source checksum differs: '+name)
    return native, parent, checksum

def run(command, cwd, out=None):
    print(' '.join(map(str, command)), flush=True)
    subprocess.run(list(map(str, command)), cwd=cwd, stdout=out,
                   stderr=subprocess.STDOUT if out else None, check=True)

def self_test(args, native):
    run(['patch','--dry-run','--batch','-p1','-i',HERE/'client.patch'],
        REPO/'target/dpi-phase2-build/client-setup-probe01/src')
    # The temporary test tree is under this task's exclusive target prefix.
    with tempfile.TemporaryDirectory(prefix='tls-constructor-check-', dir=REPO/'target/dpi-phase2-build') as tmp:
        tmp = Path(tmp)
        shutil.copytree(RUSTLS, tmp/'rustls')
        run(['patch','--batch','-p1','-i',HERE/'rustls.patch'], tmp/'rustls')
        (tmp/'no_std.rs').write_text('#![no_std]\n#![allow(dead_code)]\nextern crate std;\n#[path = '+
            json.dumps(str(tmp/'rustls/src/lab_constructor_probe.rs'))+']\npub mod probe;\n')
        run(['rustc','--edition=2021','--crate-type','lib',tmp/'no_std.rs','-o',tmp/'no_std.rlib'],REPO)
        run(['rustc','--edition=2021','--test',tmp/'rustls/src/lab_constructor_probe.rs','-o',tmp/'probe-tests'],REPO)
        run([tmp/'probe-tests'], REPO)
    print('Parent provenance, source checksums, both patches and five observer unit tests passed.',flush=True)

def path_lock(old):
    # A path patch removes exactly the registry source+checksum of this package.
    block = re.search(r'(?m)^\[\[package\]\]\nname = "rustls"\nversion = "0\.23\.46"\n.*?(?=^\[\[package\]\]|\Z)',old,re.S)
    if not block: raise ValueError('missing pinned Rustls lock entry')
    replacement = re.sub(r'(?m)^(source|checksum) = .*\n','',block.group())
    expected = old[:block.start()]+replacement+old[block.end():]
    return expected

def lock_check(old, new):
    if new != path_lock(old):
        raise ValueError('unexpected dependency/lockfile changes beyond the Rustls path entry')

def build(args, native, parent, checksum):
    work = args.work.resolve()
    if work.parent != REPO/'target/dpi-phase2-build' or not work.name.startswith('tls-constructor'):
        raise ValueError('work must use the exclusive TLS-constructor target prefix')
    if work.exists(): raise ValueError('use a new work directory; failed attempts are retained')
    work.mkdir(parents=True)
    cargo_home = args.cargo_home.resolve() if args.cargo_home else work/'cargo-home'
    if args.cargo_home:
        if not cargo_home.is_relative_to(REPO/'target/dpi-phase2-build') or not cargo_home.parts[-2].startswith('tls-constructor'):
            raise ValueError('reused Cargo home must remain in an owned TLS-constructor work directory')
        if any(not (cargo_home/name).is_dir() for name in ('registry','git')):
            raise ValueError('incomplete private Cargo cache')
    else:
        cargo_home.mkdir()
        for folder in ('registry','git'):
            run(['cp','-cR',Path.home()/'.cargo'/folder,cargo_home/folder],REPO)
    os.environ['CARGO_HOME'] = str(cargo_home)
    source = work/'src'
    source.mkdir()
    archive = work/'source.tar'
    run(['git','archive','-o',archive,parent['source']], REPO)
    run(['tar','-xf',archive,'-C',source],REPO)
    archive.unlink()
    for patch in (*native.PATCHES,'bench/socket-profile/control/server-buffer.patch',
                  'bench/first-byte/client-probe/client-setup.patch'):
        run(['patch','--batch','-p1','-i',WSS/patch],source)
    shutil.copyfile(WSS/native.MODULE,source/'easytier/src/tunnel/wss_ech_server.rs')
    if digest(source/'Cargo.lock') != parent['cargo_lock_sha256']: raise ValueError('parent lock differs')
    for path, key in [('easytier/src/tunnel/websocket.rs','patched_websocket_sha256'),
                      ('easytier/src/tunnel/tls_transport.rs','patched_tls_transport_sha256'),
                      ('easytier/src/tunnel/protocol/adapters/websocket.rs','patched_websocket_adapter_sha256')]:
        if digest(source/path) != parent[key]: raise ValueError('exported parent source differs: '+path)
    run(['patch','--batch','-p1','-i',HERE/'client.patch'],source)
    rustls = work/'rustls-0.23.46'
    shutil.copytree(RUSTLS,rustls)
    run(['patch','--batch','-p1','-i',HERE/'rustls.patch'],rustls)
    local_config = work/'rustls-override.toml'
    local_config.write_text('[patch.crates-io]\nrustls = { path = '+json.dumps(str(rustls))+' }\n')
    configs = [*args.cargo_config,local_config]
    suffix = [item for p in configs for item in ('--config',str(p))]
    old_lock = (source/'Cargo.lock').read_text()
    (work/'Cargo.lock.parent').write_text(old_lock)
    new_lock = path_lock(old_lock)
    (source/'Cargo.lock').write_text(new_lock)
    (work/'Cargo.lock.instrument').write_text(new_lock)
    (work/'Cargo.lock.diff').write_text(''.join(difflib.unified_diff(old_lock.splitlines(True),new_lock.splitlines(True),fromfile='parent',tofile='instrument')))
    lock_check(old_lock,new_lock)
    with (work/'cargo-metadata.json').open('x') as out:
        run(['cargo','metadata','--locked','--offline','--no-deps','--format-version','1',*suffix],source,out)
    with (work/'cargo-tree.txt').open('x') as out:
        run(['cargo','tree','--locked','--offline','-p','easytier','--target',parent['target'],
             '--edges','normal,build','--features',','.join(native.FLAGS),*suffix],source,out)
    lock_check(old_lock,(source/'Cargo.lock').read_text())
    cache = args.target_dir.resolve()
    if cache.parent != work.parent or not cache.name.startswith('tls-constructor'):
        raise ValueError('cache must use exclusive TLS-constructor prefix')
    if not cache.exists():
        # macOS clonefile-backed copy preserves cache speed without mutating shared cache.
        run(['cp','-cR',REPO/'target/dpi-phase2-build/target',cache],REPO)
    build_args = ['cargo','build','--locked','--offline','--release','--jobs',str(args.jobs),
                  '--target',parent['target'],'--target-dir',cache,'-p','easytier','--bin','easytier-core',
                  '--features',','.join(native.FLAGS),*suffix]
    env_values = {'CARGO_HOME':str(cargo_home),'BORING_BSSL_PATH':str(args.boringssl.resolve()),
                  'BORING_BSSL_INCLUDE_PATH':str(args.boringssl.resolve()/'include'),
                  'BORING_BSSL_RUST_CPPLIB':'c++'}
    os.environ.update(env_values)
    started = time.monotonic()
    write(work/'build-command.json',{'argv':list(map(str,build_args)),'environment':env_values})
    with (work/'build.log').open('x') as out: run(build_args,source,out)
    elapsed = time.monotonic()-started
    shutil.copy2(cache/parent['target']/'release/easytier-core',work/'easytier-core')
    shutil.copy2(args.cli,work/'easytier-cli')
    manifest = dict(parent)
    manifest.update(builder_sha256=digest(__file__),parent_core_sha256=PARENT_CORE,
        parent_manifest_sha256=digest(PARENT/'build.json'),build_elapsed_seconds=elapsed,
        build_log_sha256=digest(work/'build.log'),build_command_sha256=digest(work/'build-command.json'),
        cargo_metadata_sha256=digest(work/'cargo-metadata.json'),
        cargo_tree_sha256=digest(work/'cargo-tree.txt'),
        cargo_lock_parent_sha256=digest(work/'Cargo.lock.parent'),cargo_lock_sha256=digest(source/'Cargo.lock'),
        cargo_lock_diff_sha256=digest(work/'Cargo.lock.diff'),
        cargo_configs_sha256={str(p):digest(p) for p in configs},
        executables={name:digest(work/name) for name in ('easytier-core','easytier-cli')},
        instrument_sources_sha256={name:digest(HERE/name) for name in ('build.py','prepare.py','rustls.patch','client.patch')},
        patched_tls_transport_sha256=digest(source/'easytier/src/tunnel/tls_transport.rs'),
        patched_websocket_sha256=digest(source/'easytier/src/tunnel/websocket.rs'),
        rustls_override={'name':'rustls','version':'0.23.46','original_package_checksum':checksum['package'],
            'original_crate_sha256':checksum['archive_sha256'],
            'original_files':checksum['files'],
            'patched_files_sha256':{name:digest(rustls/name) for name in (
                'src/lib.rs','src/lab_constructor_probe.rs','src/client/client_conn.rs','src/client/hs.rs','src/client/ech.rs')},
            'lock_change':'remove only Rustls registry source and checksum, no version/features/provider changes'},
        tls_constructor_probe={'environment':'EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE','disabled':['absent','off'],
            'enabled':'on','invalid_value':'reject before constructor','prefix':'wss_tls_constructor_probe=stage',
            'stages':{name:{'parent':p,'depth':d} for name,(p,d) in STAGES.items()},
            'ech_off_stages':['constructor','hello_input','initial_key_share','emit_client_hello'],
            'seq':'entry order, zero-based; emitted sorted by seq','capacity':32,'max_depth':8,
            'clock':'CLOCK_MONOTONIC','cpu_clock':'CLOCK_THREAD_CPUTIME_ID','thread_identity':'Linux SYS_gettid',
            'emission':'after successful TLS and required ECH accepted; same socket tuple',
            'span_fields':['role','local_addr','peer_addr','ech','stage','parent','seq','depth','clock','cpu_clock',
                'start_ns','end_ns','cpu_start_ns','cpu_end_ns','thread_start','thread_end','clock_valid'],
            'clock_valid':'both clocks succeeded at both endpoints, same TID, nondecreasing readings',
            'scope':'bounded non-Send thread-local guard active only in synchronous connect, cleared before await',
            'units':'nanoseconds; no nanosecond accuracy claim','absence':'ECH-only spans structurally absent in strict mode'})
    write(work/'build.json',manifest)
    print(json.dumps({'build_json':str(work/'build.json'),'core_sha256':manifest['executables']['easytier-core'],
                      'receipt_sha256':digest(work/'build.json'),'elapsed_seconds':elapsed}),flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test',action='store_true')
    parser.add_argument('--work',type=Path,default=REPO/'target/dpi-phase2-build/tls-constructor04')
    parser.add_argument('--cargo-home',type=Path,help='reuse an existing task-private Cargo cache')
    parser.add_argument('--target-dir',type=Path,default=REPO/'target/dpi-phase2-build/tls-constructor-cache01')
    parser.add_argument('--cli',type=Path,default=REPO/'target/dpi-phase2-build/paired01/easytier-cli')
    parser.add_argument('--boringssl',type=Path,default=REPO/'target/gsd02-backend/arm64-sdk')
    parser.add_argument('--jobs',type=int,default=4)
    args = parser.parse_args()
    native,parent,checksum = validate(args)
    if args.self_test: self_test(args,native)
    else: build(args,native,parent,checksum)

if __name__ == '__main__': main()
