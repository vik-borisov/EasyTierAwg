#!/usr/bin/env python3
"""Run unchanged Phase04 RFC9369 vectors and loopback exchange against product vendor.

This verifies the standard QUIC primitives and transport settings, not EasyTier
peer admission, TUN traffic, DPI resilience, or the product's TLS provider.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--product', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--python', type=Path, required=True, help='Python with aioquic installed')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[3]
    product, work = args.product.resolve(), args.work.resolve()
    fixture = repo / '.planning/labs/04-quic/native/interop'
    vendor = product / 'vendor/quinn-proto'
    source_path = product / 'easytier/src/tunnel/quic.rs'
    source_hash = sha(source_path)
    vendor_files = {str(p.relative_to(vendor)): sha(p) for p in sorted(vendor.rglob('*')) if p.is_file()}
    work.mkdir(parents=True, exist_ok=True)
    (work / 'src').mkdir(exist_ok=True)
    shutil.copyfile(fixture / 'probe.rs', work / 'src/main.rs')
    shutil.copyfile(fixture / 'rfc9369-client-initial.hex', work / 'src/rfc9369-client-initial.hex')
    source = source_path.read_text()
    settings = ''
    for beginning, end in [('pub fn transport_config()', 'pub fn server_config()'),
                           ('pub(crate) fn endpoint_config_with_versions(', '/// Endpoint config accepting'),
                           ('fn tunnel_listener_endpoint_config(', 'fn tunnel_client_config(')]:
        settings += source[source.index(beginning):source.index(end, source.index(beginning))]
    settings += ('\nconst QUIC_VERSION_1: u32 = 1;\nconst NATIVE_TUNNEL_VERSION: u32 = QUIC_VERSION_2;'
                 '\nfn tunnel_endpoint_config() -> EndpointConfig { tunnel_listener_endpoint_config(true) }\n')
    (work / 'settings.rs').write_text(settings)
    manifest = (repo / '.planning/spikes/018-h3-capability/quinn-probe/Cargo.toml').read_text()
    manifest = manifest.replace('quinn-proto = "=0.11.18"', 'quinn-proto = "=0.11.19"')
    manifest += '\n[patch.crates-io]\nquinn-proto = { path = ' + json.dumps(str(vendor)) + ' }\n'
    (work / 'Cargo.toml').write_text(manifest)
    runner = (fixture / 'run.py').read_text()
    runner = runner.replace('HERE.parents[3] / "spikes/008-http3-quic-versions"', repr(str(repo / '.planning/spikes/008-http3-quic-versions')))
    runner = runner.replace('"quinn_proto": "0.11.18"', '"quinn_proto": "0.11.19"')
    (work / 'run.py').write_text(runner)
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return subprocess.run(command, check=True, **kwargs)

    build = ['cargo', '+1.95.0', 'build', '--offline', '--jobs', '2', '--manifest-path', str(work / 'Cargo.toml'), '--target-dir', str(work / 'target')]
    if (work / 'Cargo.lock').exists():
        build.insert(4, '--locked')
    run(build, env={**os.environ, 'NATIVE_QUIC_SETTINGS': str(work / 'settings.rs')})
    binary = work / 'target/debug/easytier-quinn-version-probe'
    result_path = work / 'results.json'
    if result_path.exists():
        result_path.unlink()
    run([str(args.python.absolute()), '-B', str(work / 'run.py'),
         '--binary', str(binary), '--output', str(result_path)])
    result = json.loads(result_path.read_text())
    assert sha(source_path) == source_hash, 'product settings changed during verification'
    assert {str(p.relative_to(vendor)): sha(p) for p in sorted(vendor.rglob('*')) if p.is_file()} == vendor_files, 'vendor changed during verification'
    result['provenance'] = {
        'checked_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'scope': 'RFC 9369 vectors and authenticated loopback stream exchange',
        'platform': platform.platform(), 'product': str(product),
        'base_revision': subprocess.check_output(
            ['git', '-C', str(product), 'merge-base', 'HEAD', 'origin/main'], text=True).strip(),
        'product_revision': subprocess.check_output(
            ['git', '-C', str(product), 'rev-parse', 'HEAD'], text=True).strip(),
        'product_uncommitted_patch': bool(subprocess.check_output(
            ['git', '-C', str(product), 'status', '--porcelain', '--untracked-files=no'])),
        'vendor_path': str(vendor), 'vendor_vcs': json.loads((vendor / '.cargo_vcs_info.json').read_text()),
        'vendor_tree_hash_algorithm': 'SHA256 of compact JSON sorted relative-path to file-SHA256 map',
        'vendor_tree_sha256': hashlib.sha256(json.dumps(vendor_files, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
        'vendor_file_count': len(vendor_files),
        'product_quic_rs_sha256': source_hash,
        'settings_sha256': sha(work / 'settings.rs'),
        'probe_rs_sha256': sha(work / 'src/main.rs'),
        'client_initial_fixture_sha256': sha(work / 'src/rfc9369-client-initial.hex'),
        'run_py_sha256': sha(work / 'run.py'), 'cargo_lock_sha256': sha(work / 'Cargo.lock'),
        'binary_sha256': sha(binary), 'tls_crypto_provider': 'ring',
        'endpoint_semantics': 'current tunnel_listener_endpoint_config(true); explicit client QUIC_VERSION_2',
        'dependency_tree': subprocess.check_output(['cargo', '+1.95.0', 'tree', '--offline', '--locked', '--manifest-path', str(work / 'Cargo.toml'), '-i', 'quinn-proto'], text=True),
        'build_env': {'NATIVE_QUIC_SETTINGS': str(work / 'settings.rs')}, 'commands': commands,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(args.output)


if __name__ == '__main__':
    main()
