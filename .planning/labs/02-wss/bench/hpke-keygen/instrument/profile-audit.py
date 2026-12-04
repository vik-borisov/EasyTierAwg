import json,os,subprocess,hashlib,sys
from pathlib import Path
repo=Path.cwd();work=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else repo/'target/dpi-phase2-build/hpke-keygen01'
home=work/'cargo-home';oldhome=repo/'target/dpi-phase2-build/tls-constructor03/cargo-home'
if not (home/'git').exists():subprocess.run(['cp','-cR',str(oldhome/'git'),str(home/'git')],check=True)
configs=[repo/'target/gsd02-backend/offline.toml',repo/'target/dpi-phase2-build/arm64.toml',repo/'target/dpi-phase2-build/bindgen.toml']
env={**os.environ,'RUSTUP_TOOLCHAIN':'1.95.0','CARGO_HOME':str(home),'RUSTC_BOOTSTRAP':'1'}
reports={}
commands={}
for name,cwd,extra,override in [
 ('parent',repo/'target/dpi-phase2-build/hpke-setup01/src',['-p','easytier','--bin','easytier-core','--features','mimalloc,amneziawg,wss-ech-lab,wss-ech-server-lab'],repo/'target/dpi-phase2-build/hpke-setup01/rustls-override.toml'),
 ('helper',work/'crate',[],work/'provider-override.toml')]:
    args=['cargo','build','--unit-graph','-Z','unstable-options','--locked','--offline','--release','--target','aarch64-unknown-linux-musl','--target-dir',str(work/(name+'-profile-only')),*extra]
    for path in [*configs,override]:args.extend(['--config',str(path)])
    commands[name]={'argv':args,'cwd':str(cwd),'environment':{'RUSTUP_TOOLCHAIN':'1.95.0','CARGO_HOME':str(home),'RUSTC_BOOTSTRAP':'1'},'mode':'unit graph output only, no compilation'}
    raw=subprocess.check_output(args,cwd=cwd,env=env,text=True)
    (work/(name+'-unit-graph.json')).write_text(raw)
    graph=json.loads(raw);units={}
    for unit in graph['units']:
        pkg=unit['pkg_id']
        for component in ['aws-lc-rs@1.18.1','aws-lc-sys@0.45.0']:
            if component in pkg and unit['target']['kind']==['lib']:
                units[component]={'profile':unit['profile'],'features':unit['features'],'mode':unit['mode'],'platform':unit['platform']}
    reports[name]=units
report={'commands':commands,'effective_rust_units':reports,'comparison':{name:reports['parent'][name]==reports['helper'][name] for name in reports['parent']}}
old_output=repo/'target/dpi-phase2-build/hpke-setup-cache01/aarch64-unknown-linux-musl/release/build/aws-lc-sys-debc6c94bae414c0/output'
new_outputs=list((work/'target/aarch64-unknown-linux-musl/release/build').glob('aws-lc-sys-*/output'))
assert len(new_outputs)==1
def native_values(path):
    import re
    lines=path.read_text().splitlines();result={}
    for key in ['OPT_LEVEL','DEBUG','HOST','TARGET','CFLAGS','CFLAGS_aarch64_unknown_linux_musl','CC_aarch64_unknown_linux_musl','CXX_aarch64_unknown_linux_musl']:
        result[key]=sorted(set(line.split(' = ',1)[1] for line in lines if line.startswith(key+' = ')))
    probe_flags={}
    for line in lines:
        match=re.search("Compilation of '([^']+)' failed",line)
        if match:
            tokens=re.findall(r'\\"([^"\\]*)\\"',line)
            if '-o' in tokens:tokens=tokens[:tokens.index('-o')]
            probe_flags[match.group(1)]=tokens
    result['actual_compiler_feature_probe_flags']=probe_flags
    return result
report['native']={'parent_output_sha256':hashlib.sha256(old_output.read_bytes()).hexdigest(),
    'helper_output_sha256':hashlib.sha256(new_outputs[0].read_bytes()).hexdigest(),
    'parent_values':native_values(old_output),'helper_values':native_values(new_outputs[0])}
report['native']['effective_values_equal']=report['native']['parent_values']==report['native']['helper_values']
(work/'parent-provider-build-output.txt').write_bytes(old_output.read_bytes())
(work/'profile-audit.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,indent=2,sort_keys=True))
