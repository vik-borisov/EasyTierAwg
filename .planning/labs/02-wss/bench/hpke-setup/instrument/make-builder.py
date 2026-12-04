#!/usr/bin/env python3
"""Derive the isolated builder from the accepted offline recipe, with explicit deltas."""
from pathlib import Path
HERE=Path(__file__).resolve().parent
OLD=HERE.parents[1]/'tls-constructor/instrument'

def change(s,a,b):
    if s.count(a)!=1: raise ValueError('builder match not unique: '+a[:90])
    return s.replace(a,b,1)

text=(OLD/'build.py').read_text()
text=text.replace('TLS-constructor','HPKE-setup').replace('tls-constructor','hpke-setup')
text=change(text,"PARENT = WSS / 'bench/first-byte/client-probe'","PARENT = WSS / 'bench/tls-constructor/instrument'")
text=change(text,"PARENT_CORE = 'cd7369874c5cfcfabc8e81d0116aee26d3f295af05c24806b5ea715fa30ab19e'","PARENT_CORE = 'a5cb56cf29cccc1c276d5faa9378ccb5c663046d84f5b878939b3d5000c963ab'")
text=change(text,"PARENT_RECEIPT = 'cdf010bb290233a37aa04dd770875c2377519ab67cc51ea69825f724aeea0522'","PARENT_RECEIPT = '84d08cf83c9155eea2744bebf7c341f069f3b35ed1cf81ee25bd375f73ca7b59'")
start=text.index('STAGES = {');end=text.index('\n\ndef digest',start)
text=text[:start]+'''STAGES = {
    'constructor': ('root',0), 'hello_input':('constructor',1),'initial_key_share':('constructor',1),
    'ech_state':('constructor',1),'hpke_setup':('ech_state',2),'hpke_info':('hpke_setup',3),
    'hpke_public_clone':('hpke_setup',3),'setup_sealer':('hpke_setup',3),'sealer_new':('setup_sealer',4),
    'encap':('sealer_new',5),'keygen':('encap',6),'public_key':('encap',6),'kem_context':('encap',6),
    'agree':('encap',6),'extract_expand':('agree',7),'encap_result':('encap',6),
    'key_schedule':('sealer_new',5),'emit_client_hello':('constructor',1),
    'ech_hello':('emit_client_hello',2),'hpke_seal':('ech_hello',3),
}
'''+text[end:]
start=text.index('def validate(args):');end=text.index('\ndef run(',start)
text=text[:start]+'''def validate(args):
    previous=load(PARENT/'build.py','accepted_tls_constructor_builder')
    native,original,checksum=previous.validate(args)
    parent=read(PARENT/'build.json')
    if digest(PARENT/'build.json')!=PARENT_RECEIPT or parent['executables']['easytier-core']!=PARENT_CORE:
        raise ValueError('accepted TLS constructor receipt differs')
    for name,value in parent['instrument_sources_sha256'].items():
        if digest(PARENT/name)!=value: raise ValueError('accepted measurement source differs: '+name)
    if digest(REPO/'target/dpi-phase2-build/tls-constructor04/easytier-core')!=PARENT_CORE:
        raise ValueError('accepted parent ELF differs')
    return native,parent,checksum

'''+text[end:]
text=change(text,"REPO/'target/dpi-phase2-build/client-setup-probe01/src'","REPO/'target/dpi-phase2-build/tls-constructor04/src'")
text=change(text,"shutil.copytree(RUSTLS, tmp/'rustls')","shutil.copytree(REPO/'target/dpi-phase2-build/tls-constructor04/rustls-0.23.46', tmp/'rustls')")
text=text.replace('five observer unit tests','six observer unit tests')
text=change(text,"not cargo_home.parts[-2].startswith('hpke-setup')","not cargo_home.parts[-2].startswith(('hpke-setup','tls-constructor'))")
text=change(text,"shutil.copyfile(WSS/native.MODULE,source/'easytier/src/tunnel/wss_ech_server.rs')",
    "shutil.copyfile(WSS/native.MODULE,source/'easytier/src/tunnel/wss_ech_server.rs')\n    run(['patch','--batch','-p1','-i',PARENT/'client.patch'],source)\n    (source/'Cargo.lock').write_text(path_lock((source/'Cargo.lock').read_text()))")
text=change(text,"shutil.copytree(RUSTLS,rustls)\n    run(['patch','--batch','-p1','-i',HERE/'rustls.patch'],rustls)",
    "shutil.copytree(RUSTLS,rustls)\n    run(['patch','--batch','-p1','-i',PARENT/'rustls.patch'],rustls)\n    for name,value in parent['rustls_override']['patched_files_sha256'].items():\n        if digest(rustls/name)!=value: raise ValueError('exported parent Rustls source differs: '+name)\n    run(['patch','--batch','-p1','-i',HERE/'rustls.patch'],rustls)")
text=change(text,"REPO/'target/dpi-phase2-build/target',cache","REPO/'target/dpi-phase2-build/tls-constructor-cache01',cache")
text=change(text,"    manifest = dict(parent)",'''    helper_source=work/'clock-calibration.rs'
    native_clock=source/'easytier/src/tunnel/lab_hpke_clock.rs'
    if digest(native_clock)!=digest(HERE/'native-clock.rs'): raise ValueError('native clock source differs')
    helper_source.write_text('#[path='+json.dumps(str(native_clock))+']\\nmod clock;\\n'+(HERE/'clock-calibration.rs').read_text())
    helper_args=['rustc','--edition=2021','--target',parent['target'],'--sysroot',
        '/private/tmp/wsslabbld-1201-0909/rust-std-1.95.0-aarch64-unknown-linux-musl/rust-std-aarch64-unknown-linux-musl',
        '-C','linker=/private/tmp/wsslabbld-1201-0909/zigcc','-C','target-feature=+crt-static','-O',
        str(helper_source),'-o',str(work/'clock-calibration')]
    with (work/'clock-calibration-build.log').open('x') as out:run(helper_args,source,out)
    write(work/'clock-calibration-command.json',{'argv':helper_args})
    manifest = dict(parent)''')
text=change(text,"('build.py','prepare.py','rustls.patch','client.patch')","('build.py','make-builder.py','prepare.py','rustls.patch','client.patch','native-clock.rs','clock-calibration.rs')")
text=change(text,"'src/lib.rs','src/lab_constructor_probe.rs','src/client/client_conn.rs','src/client/hs.rs','src/client/ech.rs')",
    "'src/lib.rs','src/lab_constructor_probe.rs','src/client/client_conn.rs','src/client/hs.rs','src/client/ech.rs','src/crypto/aws_lc_rs/hpke.rs')")
text=change(text,"'prefix':'wss_tls_constructor_probe=stage'","'prefix':'wss_hpke_setup_probe=stage'")
text=change(text,"'thread_identity':'Linux SYS_gettid'","'thread_identity':'Linux libc gettid before/after CPU bracket'")
text=change(text,"'start_ns','end_ns','cpu_start_ns','cpu_end_ns','thread_start','thread_end','clock_valid'",
    "'pid','start_mono_before_ns','start_cpu_ns','start_mono_after_ns','start_tid_before','start_tid_after','start_error_mask','start_mono_before_errno','start_cpu_errno','start_mono_after_errno','end_mono_before_ns','end_cpu_ns','end_mono_after_ns','end_tid_before','end_tid_after','end_error_mask','end_mono_before_errno','end_cpu_errno','end_mono_after_errno','clock_valid','suite_present','kem_id','kdf_id','aead_id'")
text=change(text,"'clock_valid':'both clocks succeeded at both endpoints, same TID, nondecreasing readings'",
    "'clock_valid':'native error masks zero, identical PID/TID at both snapshots, ordered monotonic brackets, nondecreasing CPU'")
text=change(text,"    write(work/'build.json',manifest)",'''    manifest['clock_calibration']={'sha256':digest(work/'clock-calibration'),
        'source_sha256':digest(HERE/'clock-calibration.rs'),'native_clock_sha256':digest(native_clock),
        'command_sha256':digest(work/'clock-calibration-command.json'),
        'build_log_sha256':digest(work/'clock-calibration-build.log'),
        'native_clock_used_by':'EasyTier callback converted field-for-field into safe Rustls Snapshot; helper compiles identical source by path',
        'arguments':[],'schema':1,'counts':{'fast':128,'compute':8,'sleep':8},'requested_ns':100000000,
        'snapshot_fields':['pid','mono_before_ns','cpu_ns','mono_after_ns','tid_before','tid_after','error_mask','mono_before_errno','cpu_errno','mono_after_errno']}
    write(work/'build.json',manifest)''')
text=change(text,"default=REPO/'target/dpi-phase2-build/hpke-setup04'","default=REPO/'target/dpi-phase2-build/hpke-setup01'")
text=change(text,"parser.add_argument('--cargo-home',type=Path,help=", "parser.add_argument('--cargo-home',type=Path,default=REPO/'target/dpi-phase2-build/tls-constructor03/cargo-home',help=")
start=text.index("    helper_source=work/'clock-calibration.rs'")
end=text.index('\ndef main():',start)
finish_body=text[start:end]
finish_body=change(finish_body,"    write(work/'build.json',manifest)","    if recovery is not None: manifest['helper_recovery']=recovery\n    write(work/'build.json',manifest)")
text=text[:start]+'''    finish_helper(args,parent,checksum,work,source,rustls,configs,elapsed)

def finish_helper(args,parent,checksum,work,source,rustls,configs,elapsed,recovery=None):
'''+finish_body+'''
def resume_helper(args,parent,checksum):
    work=args.work.resolve()
    if work.parent!=REPO/'target/dpi-phase2-build' or not work.name.startswith('hpke-setup'):
        raise ValueError('resume must remain in the owned HPKE work directory')
    core=work/'easytier-core'
    if not args.expected_core or digest(core)!=args.expected_core:
        raise ValueError('resume requires the exact completed core SHA')
    log=(work/'build.log').read_text()
    if 'Finished `release` profile' not in log or 'error:' in log or 'error[' in log:
        raise ValueError('core compile did not finish successfully')
    source=work/'src';rustls=work/'rustls-0.23.46'
    native_clock=source/'easytier/src/tunnel/lab_hpke_clock.rs'
    if digest(native_clock)!=digest(HERE/'native-clock.rs'):raise ValueError('shared clock source changed')
    previous=read(work/'helper-recovery.json') if (work/'helper-recovery.json').exists() else None
    failed={}
    for name in ('clock-calibration.rs','clock-calibration-build.log'):
        old=work/name
        if not old.exists():continue
        index=1
        while (work/(name+'.failed'+str(index).zfill(2))).exists():index+=1
        saved=work/(name+'.failed'+str(index).zfill(2))
        old.rename(saved);failed[saved.name]=digest(saved)
    failed['builder']=digest(work/'build.builder.failed01.py')
    recovery={'reason':'E0753 inner doc comment followed the generated module item',
        'preserved_failed_files_sha256':failed,'completed_core_sha256':args.expected_core,
        'native_clock_sha256':digest(native_clock),'core_recompiled':False,
        'core_build_finish_line':next(line for line in log.splitlines() if 'Finished `release` profile' in line),
        'command':['--resume-helper','--expected-core',args.expected_core],
        'previous_recovery':previous}
    write(work/'helper-recovery.json',recovery)
    os.environ['CARGO_HOME']=str(args.cargo_home.resolve())
    configs=[*args.cargo_config,work/'rustls-override.toml']
    finish_helper(args,parent,checksum,work,source,rustls,configs,None,recovery)
    if digest(core)!=args.expected_core:raise ValueError('completed core changed during helper recovery')

'''+text[end:]
text=change(text,"parser.add_argument('--self-test',action='store_true')","parser.add_argument('--self-test',action='store_true')\n    parser.add_argument('--resume-helper',action='store_true')\n    parser.add_argument('--expected-core')")
text=change(text,"if args.self_test: self_test(args,native)\n    else: build(args,native,parent,checksum)","if args.self_test: self_test(args,native)\n    elif args.resume_helper: resume_helper(args,parent,checksum)\n    else: build(args,native,parent,checksum)")
(HERE/'build.py').write_text(text)
