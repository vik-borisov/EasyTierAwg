#!/usr/bin/env python3
"""Locked offline ARM64 helper, with a one-call metadata-only AWS-LC patch."""
import argparse,difflib,hashlib,json,os,re,shutil,struct,subprocess,tarfile,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[5]
OLD=REPO/'.planning/labs/02-wss/bench/hpke-setup/instrument'
BASE=REPO/'target/dpi-phase2-build/hpke-setup01'
HOME=REPO/'target/dpi-phase2-build/tls-constructor03/cargo-home'
SYS=HOME/'registry/src/-c6d0cf3731959a74/aws-lc-sys-0.45.0'
PROVIDER_C='aws-lc/crypto/fipsmodule/curve25519/curve25519.c'
TARGET='aarch64-unknown-linux-musl'
CONFIGS=[REPO/'target/gsd02-backend/offline.toml',REPO/'target/dpi-phase2-build/arm64.toml',REPO/'target/dpi-phase2-build/bindgen.toml']
FP=REPO/'target/dpi-phase2-build/hpke-setup-cache01'/TARGET/'release/.fingerprint'

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda:f.read(1024*1024),b''):h.update(data)
    return h.hexdigest()
def read(p):return json.loads(Path(p).read_text())
def write(p,v):Path(p).write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
def run(argv,cwd,out=None):
    print(' '.join(map(str,argv)),flush=True)
    subprocess.run(list(map(str,argv)),cwd=cwd,check=True,stdout=out,stderr=subprocess.STDOUT if out else None)
def packages(text):
    result={}
    for block in text.split('[[package]]')[1:]:
        fields=dict(re.findall(r'(?m)^(name|version|source|checksum) = "([^"]*)"$',block))
        result[(fields['name'],fields['version'])]=fields
    return result
def fingerprint(root,name):
    files=list(root.glob(name+'-*/lib-'+name.replace('-','_')+'.json'))
    if len(files)!=1:raise ValueError('not one fingerprint for '+name)
    return files[0],read(files[0])
def validate():
    parent=read(OLD/'build.json')
    if sha(OLD/'build.json')!='8f6e4d90236c915a35663c0ceb73f27ff3632ca8d1ada542b023d8e27039f137':raise ValueError('02-11 receipt changed')
    if sha(HERE/'native-clock.rs')!=parent['clock_calibration']['native_clock_sha256']:raise ValueError('clock source changed')
    if sha(BASE/'clock-calibration')!=parent['clock_calibration']['sha256']:raise ValueError('calibrator changed')
    for path in CONFIGS:
        if sha(path)!=parent['cargo_configs_sha256'][str(path)]:raise ValueError('cross config changed')
    os.environ['RUSTUP_TOOLCHAIN']='1.95.0'
    for exe in ('rustc','cargo'):
        if subprocess.check_output([exe,'--version'],text=True).strip()!=parent[exe]:raise ValueError('toolchain changed')
    policy=[key for key in os.environ if key.startswith(('AWS_LC_SYS_','AWSLC_'))]
    if policy:raise ValueError('unexpected provider environment overrides: '+','.join(policy))
    return parent
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,default=REPO/'target/dpi-phase2-build/hpke-keygen01')
    parser.add_argument('--jobs',type=int,default=4)
    parser.add_argument('--resume-verify',action='store_true')
    parser.add_argument('--expected-binary')
    args=parser.parse_args();parent=validate();work=args.work.resolve()
    if args.resume_verify:return resume_verify(args,parent,work)
    if work.parent!=REPO/'target/dpi-phase2-build' or not work.name.startswith('hpke-keygen') or work.exists():raise ValueError('fresh owned work directory required')
    work.mkdir();private_home=work/'cargo-home';private_home.mkdir()
    run(['cp','-cR',HOME/'registry',private_home/'registry'],REPO)
    os.environ['CARGO_HOME']=str(private_home)
    oldlock=(OLD/'Cargo.lock.instrument').read_text();oldpackages=packages(oldlock)
    # Verify original package bytes, then compare every source member to the archive.
    crate=REPO/'target/gsd02-backend/registry/aws-lc-sys-0.45.0.crate'
    expected=oldpackages[('aws-lc-sys','0.45.0')]['checksum']
    if sha(crate)!=expected:raise ValueError('original AWS-LC package checksum differs')
    original_files={}
    with tarfile.open(crate,'r:gz') as archive:
        for item in archive.getmembers():
            if item.isdir():continue
            if not item.isfile() or not item.name.startswith('aws-lc-sys-0.45.0/'):raise ValueError('unexpected crate member')
            name=item.name[len('aws-lc-sys-0.45.0/'):]
            if '..' in Path(name).parts or Path(name).is_absolute():raise ValueError('unsafe package member')
            digest=hashlib.sha256(archive.extractfile(item).read()).hexdigest()
            if sha(SYS/name)!=digest:raise ValueError('original source changed: '+name)
            original_files[name]=digest
    provider=work/'aws-lc-sys-0.45.0'
    run(['cp','-cR',SYS,provider],REPO)
    run(['patch','--batch','-p1','-i',HERE/'rng.patch'],provider)
    source=work/'crate';(source/'src').mkdir(parents=True);(source/'.cargo').mkdir()
    shutil.copyfile(BASE/'src/.cargo/config.toml',source/'.cargo/config.toml')
    for name in ('main.rs','native-clock.rs'):shutil.copyfile(HERE/name,source/'src'/name)
    zeroize=next(v for n,v in oldpackages if n=='zeroize')
    manifest='''[package]
name="hpke-keygen-lab"
version="0.1.0"
edition="2021"
[workspace]
[dependencies]
aws-lc-rs={version="=1.18.1",default-features=false,features=["aws-lc-sys","prebuilt-nasm"]}
zeroize={version="='''+zeroize+'''",default-features=false}
[profile.release]
panic="abort"
lto=true
codegen-units=1
opt-level=3
strip=true
'''
    (source/'Cargo.toml').write_text(manifest)
    (source/'Cargo.lock').write_text(oldlock);(work/'Cargo.lock.parent').write_text(oldlock)
    override=work/'provider-override.toml';override.write_text('[patch.crates-io]\naws-lc-sys={path='+json.dumps(str(provider))+'}\n')
    configs=[*CONFIGS,override];suffix=[item for p in configs for item in ('--config',str(p))]
    with (work/'cargo-metadata.json').open('x') as out:
        run(['cargo','metadata','--offline','--format-version','1','--filter-platform',TARGET,*suffix],source,out)
    newlock=(source/'Cargo.lock').read_text();newpackages=packages(newlock)
    for key,value in newpackages.items():
        if key==('hpke-keygen-lab','0.1.0'):continue
        if key not in oldpackages:raise ValueError('new dependency/version: '+str(key))
        expected_fields=dict(oldpackages[key])
        if key==('aws-lc-sys','0.45.0'):
            expected_fields.pop('source',None);expected_fields.pop('checksum',None)
        if value!=expected_fields:raise ValueError('unexpected dependency identity change: '+str(key))
    (work/'Cargo.lock.instrument').write_text(newlock)
    (work/'Cargo.lock.diff').write_text(''.join(difflib.unified_diff(oldlock.splitlines(True),newlock.splitlines(True),fromfile='02-11',tofile='helper')))
    write(work/'graph-delta.json',{'new_root':['hpke-keygen-lab','0.1.0'],'selected_parent_packages':[list(k) for k in sorted(newpackages) if k[0]!='hpke-keygen-lab'],
        'omitted_parent_package_count':len(set(oldpackages)-set(newpackages)),'only_source_override':['aws-lc-sys','0.45.0'],'all_selected_versions_unchanged':True})
    with (work/'cargo-tree.txt').open('x') as out:run(['cargo','tree','--locked','--offline','--target',TARGET,'--edges','normal,build',*suffix],source,out)
    cache=work/'target'
    command=['cargo','build','--locked','--offline','--release','--jobs',str(args.jobs),'--target',TARGET,'--target-dir',cache,*suffix]
    write(work/'build-command.json',{'argv':list(map(str,command)),'environment':{'CARGO_HOME':str(private_home),'RUSTUP_TOOLCHAIN':'1.95.0'}})
    started=time.monotonic()
    with (work/'build.log').open('x') as out:run(command,source,out)
    elapsed=time.monotonic()-started
    binary=cache/TARGET/'release/hpke-keygen-lab';shutil.copy2(binary,work/'hpke-keygen')
    shutil.copy2(BASE/'clock-calibration',work/'clock-calibration')
    finalize(args,parent,work,source,provider,original_files,configs,elapsed)

def finalize(args,parent,work,source,provider,original_files,configs,elapsed,recovery=None):
    cache=work/'target';crate=REPO/'target/gsd02-backend/registry/aws-lc-sys-0.45.0.crate'
    with (work/'profile-audit.log').open('w') as out:run(['python3','-B',HERE/'profile-audit.py',work],REPO,out)
    audit=read(work/'profile-audit.json')
    if not all(audit['comparison'].values()) or not audit['native']['effective_values_equal']:
        raise ValueError('effective provider Rust/native flags differ')
    header=(work/'hpke-keygen').read_bytes()[:64]
    if header[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',header,18)[0]!=183:raise ValueError('not ARM64 ELF')
    feature_report={}
    for name,wanted in [('aws-lc-rs',['aws-lc-sys','prebuilt-nasm']),('aws-lc-sys',['prebuilt-nasm'])]:
        oldpath,oldfp=fingerprint(FP,name);newpath,newfp=fingerprint(cache/TARGET/'release/.fingerprint',name)
        if json.loads(newfp['features'])!=wanted or newfp['features']!=oldfp['features'] or newfp['rustflags']!=oldfp['rustflags'] :
            raise ValueError('provider feature/profile/rustflag drift: '+name)
        feature_report[name]={'features':wanted,'rustflags':newfp['rustflags'],'profile':newfp['profile'],
            'parent_opaque_profile_hash':oldfp['profile'],'helper_opaque_profile_hash':newfp['profile'],'effective_rust_profile':audit['effective_rust_units']['helper'][name+'@'+('1.18.1' if name=='aws-lc-rs' else '0.45.0')]['profile'],
            'parent_fingerprint_sha256':sha(oldpath),'actual_fingerprint_sha256':sha(newpath)}
    write(work/'features.json',feature_report)
    native_outputs=list((cache/TARGET/'release/build').glob('aws-lc-sys-*/output'))
    if len(native_outputs)!=1:raise ValueError('not one native provider build output')
    shutil.copy2(native_outputs[0],work/'provider-build-output.txt')
    write(work/'provider-source.json',{'version':'0.45.0','original_crate_sha256':sha(crate),'original_files':original_files,
        'only_modified_file':PROVIDER_C,'original_file_sha256':original_files[PROVIDER_C],'patched_file_sha256':sha(provider/PROVIDER_C),
        'rand_call':'one RAND_bytes(dest,len), unchanged integer result to original AWSLC_ABORT_IF_NOT_ONE',
        'rng_policy_changed':False})
    public_files=['build.py','prepare.py','main.rs','native-clock.rs','rng.patch','profile-audit.py']
    receipt={'schema':1,'target':TARGET,'profile':{'panic':'abort','lto':True,'codegen_units':1,'opt_level':3,'strip':True},
        'locked':True,'offline':True,'build_elapsed_seconds':elapsed,'parent_manifest_sha256':sha(OLD/'build.json'),
        'rustc':parent['rustc'],'cargo':parent['cargo'],'executables':{'hpke-keygen':sha(work/'hpke-keygen')},
        'clock_calibration':parent['clock_calibration'],'native_clock_sha256':sha(HERE/'native-clock.rs'),
        'instrument_sources_sha256':{name:sha(HERE/name) for name in public_files},
        'public_artifacts_sha256':{name:sha(work/name) for name in ['Cargo.lock.parent','Cargo.lock.instrument','Cargo.lock.diff','graph-delta.json','cargo-tree.txt','features.json','provider-source.json','build-command.json','provider-build-output.txt','profile-audit.json','parent-provider-build-output.txt']},
        'cargo_toml_sha256':sha(source/'Cargo.toml'),'build_log_sha256':sha(work/'build.log'),
        'cargo_configs_sha256':{str(p):sha(p) for p in configs},'source_cargo_config_sha256':sha(source/'.cargo/config.toml'),
        'interface':{'argv':['--mode','K|R','--probe','off|on','--slot-id','ASCII','--wait-stdin'],
            'schema':1,'calls':8,'probe':'string on|off','rng_len':32,'same_elf_switch':True,
            't1':'copy of end of first keygen, before result inspection/drop','records':'in memory, output only after calls',
            'startup':'argv/records/clocks only before t0; pre-main library startup unobserved'}}
    if recovery is not None:receipt['verification_recovery']=recovery
    write(work/'build.json',receipt)
    print(json.dumps({'binary_sha256':receipt['executables']['hpke-keygen'],'manifest_sha256':sha(work/'build.json'),'elapsed_seconds':elapsed}),flush=True)

def resume_verify(args,parent,work):
    if work.parent!=REPO/'target/dpi-phase2-build' or not work.name.startswith('hpke-keygen'):
        raise ValueError('owned work required')
    if not args.expected_binary or sha(work/'hpke-keygen')!=args.expected_binary:
        raise ValueError('exact completed helper SHA required')
    if 'Finished `release` profile' not in (work/'build.log').read_text():raise ValueError('build incomplete')
    source=work/'crate';provider=work/'aws-lc-sys-0.45.0'
    for name in ['main.rs','native-clock.rs']:
        if sha(source/'src'/name)!=sha(HERE/name):raise ValueError('compiled helper source changed')
    original_files={};crate=REPO/'target/gsd02-backend/registry/aws-lc-sys-0.45.0.crate'
    with tarfile.open(crate,'r:gz') as archive:
        for item in archive.getmembers():
            if not item.isfile():continue
            name=item.name[len('aws-lc-sys-0.45.0/'):]
            digest=hashlib.sha256(archive.extractfile(item).read()).hexdigest()
            original_files[name]=digest
            if name!=PROVIDER_C and sha(provider/name)!=digest:raise ValueError('provider source changed')
    recovery={'reason':'opaque Cargo profile hash differed across workspace graphs; effective Rust and native profiles independently verified',
        'compiled_binary_sha256':args.expected_binary,'binary_recompiled':False,
        'initial_builder_sha256':sha(work/'build.failed-profile-guard.py'),'tool_archive_id':'3967f05d99a7ec40',
        'build_finish_line':next(line for line in (work/'build.log').read_text().splitlines() if 'Finished `release` profile' in line)}
    os.environ['CARGO_HOME']=str(work/'cargo-home')
    finalize(args,parent,work,source,provider,original_files,[*CONFIGS,work/'provider-override.toml'],None,recovery)
    if sha(work/'hpke-keygen')!=args.expected_binary:raise ValueError('completed helper changed')
if __name__=='__main__':main()
