#!/usr/bin/env python3
"""Generate incremental measurement patches against the accepted 02-09 source."""
import difflib
import importlib.util
import re
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[5]
WSS=REPO/'.planning/labs/02-wss'
PARENT=REPO/'target/dpi-phase2-build/tls-constructor04'

def load_old():
    spec=importlib.util.spec_from_file_location('accepted_prepare',WSS/'bench/tls-constructor/instrument/prepare.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def replace(text,old,new):
    if text.count(old)!=1: raise ValueError('not exactly one source match: '+old[:90])
    return text.replace(old,new,1)

def diff(name,old,new):
    return ''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+name,tofile='b/'+name))

EMIT=r'''pub(crate) fn emit_tls_constructor_spans(
    spans: &[rustls::lab_constructor_probe::Span],
    local_addr: std::net::SocketAddr,
    peer_addr: std::net::SocketAddr,
    require_ech: bool,
) {
    for span in spans {
        let stage=span.stage; let parent=span.parent; let seq=span.seq; let depth=span.depth;
        let s=&span.start; let e=&span.end;
        let pid=s.pid;
        let clock_valid=s.error_mask==0 && e.error_mask==0 && s.pid==e.pid
            && s.tid_before==e.tid_after && s.mono_after_ns<=e.mono_before_ns && s.cpu_ns<=e.cpu_ns;
        let ech=u8::from(require_ech);
        let suite_present=span.suite.is_some();
        let (kem_id,kdf_id,aead_id)=span.suite.unwrap_or((0,0,0));
        tracing::info!(
            "wss_hpke_setup_probe=stage role=client local_addr={local_addr} peer_addr={peer_addr} ech={ech} pid={pid} stage={stage} parent={parent} seq={seq} depth={depth} clock=CLOCK_MONOTONIC cpu_clock=CLOCK_THREAD_CPUTIME_ID start_mono_before_ns={} start_cpu_ns={} start_mono_after_ns={} start_tid_before={} start_tid_after={} start_error_mask={} start_mono_before_errno={} start_cpu_errno={} start_mono_after_errno={} end_mono_before_ns={} end_cpu_ns={} end_mono_after_ns={} end_tid_before={} end_tid_after={} end_error_mask={} end_mono_before_errno={} end_cpu_errno={} end_mono_after_errno={} clock_valid={clock_valid} suite_present={suite_present} kem_id={kem_id} kdf_id={kdf_id} aead_id={aead_id}",
            s.mono_before_ns,s.cpu_ns,s.mono_after_ns,s.tid_before,s.tid_after,s.error_mask,s.mono_before_errno,s.cpu_errno,s.mono_after_errno,
            e.mono_before_ns,e.cpu_ns,e.mono_after_ns,e.tid_before,e.tid_after,e.error_mask,e.mono_before_errno,e.cpu_errno,e.mono_after_errno
        );
    }
}
'''

def generate():
    old=load_old()
    snapshot=re.search(r'#\[derive\(Clone, Copy, Debug, Default\)\]\npub struct Snapshot \{.*?\n\}',
                       (HERE/'native-clock.rs').read_text(),re.S).group()
    probe=re.sub(r'#\[derive\(Clone, Copy, Debug, Default\)\]\npub struct Snapshot \{.*?\n\}',
                 snapshot,old.PROBE,count=1,flags=re.S)
    probe=replace(probe,'    pub end: Snapshot,','    pub end: Snapshot,\n    pub suite: Option<(u16,u16,u16)>,')
    probe=replace(probe,'    invalid: bool,','    invalid: bool,\n    suite: Option<(u16,u16,u16)>,')
    probe=replace(probe,'next: 0, invalid: false,','next: 0, invalid: false, suite: None,')
    probe=replace(probe,'state.spans.sort_by_key(|span| span.seq);','for span in &mut state.spans { span.suite=state.suite; }\n            state.spans.sort_by_key(|span| span.seq);')
    probe=replace(probe,'Span { stage, parent, seq, depth, start, end }','Span { stage, parent, seq, depth, start, end, suite: None }')
    probe=replace(probe,'Snapshot { mono_ns: 7, cpu_ns: 3, thread_id: 1, valid: true }',
                  'Snapshot { pid:1,mono_before_ns:7,mono_after_ns:7,cpu_ns:3,tid_before:1,tid_after:1,..Snapshot::default() }')
    probe=probe.replace('rows[1].start.thread_id, rows[1].end.thread_id','rows[1].start.tid_before, rows[1].end.tid_after')
    probe+='''
pub fn set_suite(kem:u16,kdf:u16,aead:u16) {
    ACTIVE.with(|active| {
        if let Some(state)=active.borrow_mut().as_mut() {
            if state.suite.is_some_and(|s|s!=(kem,kdf,aead)) { state.invalid=true; }
            state.suite=Some((kem,kdf,aead));
        }
    });
}
'''
    # Test the complete planned nesting/20-record count as well as the >32 guard.
    probe+='''
#[cfg(test)]
mod hpke_tests {
    use super::*;
    fn clock()->Snapshot { Snapshot::default() }
    #[test]
    fn complete_tree_capacity_and_suite_propagation() {
        let guard=activate(clock).unwrap();
        measure("constructor",|| {
            measure("hello_input",||()); measure("initial_key_share",||());
            measure("ech_state",||measure("hpke_setup",|| {
                measure("hpke_info",||());measure("hpke_public_clone",||());
                measure("setup_sealer",|| {
                    set_suite(32,1,1);
                    measure("sealer_new",|| {
                        measure("encap",|| {
                            measure("keygen",||());measure("public_key",||());measure("kem_context",||());
                            measure("agree",||measure("extract_expand",||()));measure("encap_result",||());
                        });
                        measure("key_schedule",||());
                    });
                });
            }));
            measure("emit_client_hello",||measure("ech_hello",||measure("hpke_seal",||())));
        });
        let rows=guard.finish().unwrap();
        assert_eq!(rows.len(),20);assert_eq!(rows.iter().map(|s|s.depth).max(),Some(7));
        assert!(rows.iter().all(|s|s.suite==Some((32,1,1))));
        assert!(rows.iter().enumerate().all(|(i,s)|i==s.seq));
    }
}
'''
    patches=[]
    name='src/lab_constructor_probe.rs';before=(PARENT/'rustls-0.23.46'/name).read_text()
    if before!=old.PROBE: raise ValueError('accepted observer module differs')
    patches.append(diff(name,before,probe))
    name='src/client/ech.rs';before=(PARENT/'rustls-0.23.46'/name).read_text()
    after=replace(before,'''            config.suite.setup_sealer(
                &config.hpke_info(),
                &HpkePublicKey(key_config.public_key.0.clone()),
            )''','''            let info=crate::lab_constructor_probe::measure("hpke_info",||config.hpke_info());
            let public=crate::lab_constructor_probe::measure("hpke_public_clone",||HpkePublicKey(key_config.public_key.0.clone()));
            crate::lab_constructor_probe::measure("setup_sealer",||config.suite.setup_sealer(&info,&public))''')
    patches.append(diff(name,before,after))
    name='src/crypto/aws_lc_rs/hpke.rs';before=(PARENT/'rustls-0.23.46'/name).read_text()
    after=replace(before,'let (encap, sealer) = Sealer::new(self, info, pub_key)?;',
        '''crate::lab_constructor_probe::set_suite(self.suite.kem.into(),self.suite.sym.kdf_id.into(),self.suite.sym.aead_id.into());
        let (encap, sealer) = crate::lab_constructor_probe::measure("sealer_new",||Sealer::new(self, info, pub_key))?;''')
    after=replace(after,'let (shared_secret, enc) = suite.dh_kem.encap(pub_key)?;',
        'let (shared_secret, enc) = crate::lab_constructor_probe::measure("encap",||suite.dh_kem.encap(pub_key))?;')
    after=replace(after,'''let (shared_secret, enc) = crate::lab_constructor_probe::measure("encap",||suite.dh_kem.encap(pub_key))?;
        let key_schedule = suite.key_schedule(shared_secret, info)?;''',
        '''let (shared_secret, enc) = crate::lab_constructor_probe::measure("encap",||suite.dh_kem.encap(pub_key))?;
        let key_schedule = crate::lab_constructor_probe::measure("key_schedule",||suite.key_schedule(shared_secret, info))?;''')
    after=replace(after,'''        let sk_e =
            agreement::PrivateKey::generate(self.agreement_algorithm).map_err(unspecified_err)?;''',
        '''        let sk_e = crate::lab_constructor_probe::measure("keygen",||
            agreement::PrivateKey::generate(self.agreement_algorithm)).map_err(unspecified_err)?;''')
    after=replace(after,'''        let enc = sk_e
            .compute_public_key()
            .map_err(unspecified_err)?;
        let pk_r = agreement::UnparsedPublicKey::new(self.agreement_algorithm, &recipient.0);
        let kem_context = [enc.as_ref(), pk_r.bytes()].concat();''',
        '''        let enc = crate::lab_constructor_probe::measure("public_key",||sk_e.compute_public_key()).map_err(unspecified_err)?;
        let (pk_r,kem_context) = crate::lab_constructor_probe::measure("kem_context",|| {
            let pk_r=agreement::UnparsedPublicKey::new(self.agreement_algorithm,&recipient.0);
            let context=[enc.as_ref(),pk_r.bytes()].concat();
            (pk_r,context)
        });''')
    after=replace(after,'''        let shared_secret = agreement::agree(&sk_e, pk_r, aws_lc_rs::error::Unspecified, |dh| {
            Ok(self.extract_and_expand(dh, &kem_context))
        })
        .map_err(unspecified_err)?;

        Ok((
            KemSharedSecret(shared_secret),
            EncapsulatedSecret(enc.as_ref().into()),
        ))''','''        let shared_secret = crate::lab_constructor_probe::measure("agree",|| {
            agreement::agree(&sk_e,pk_r,aws_lc_rs::error::Unspecified,|dh| {
                crate::lab_constructor_probe::measure("extract_expand",||Ok(self.extract_and_expand(dh,&kem_context)))
            })
        }).map_err(unspecified_err)?;
        crate::lab_constructor_probe::measure("encap_result",||Ok((
            KemSharedSecret(shared_secret),EncapsulatedSecret(enc.as_ref().into()),
        )))''')
    patches.append(diff(name,before,after));(HERE/'rustls.patch').write_text(''.join(patches))
    fields=['pid','mono_before_ns','cpu_ns','mono_after_ns','tid_before','tid_after','error_mask','mono_before_errno','cpu_errno','mono_after_errno']
    callback='''#[path="lab_hpke_clock.rs"]
mod lab_hpke_clock;
fn tls_constructor_snapshot() -> rustls::lab_constructor_probe::Snapshot {
    let s=lab_hpke_clock::snapshot();
    rustls::lab_constructor_probe::Snapshot {'''+','.join(f'{name}:s.{name}' for name in fields)+'''}
}

'''
    client=re.sub(r'#\[cfg\(target_os = "linux"\)\]\nfn tls_constructor_snapshot\(\).*?(?=pub\(crate\) fn tls_constructor_measure)',
        callback,old.CLIENT,count=1,flags=re.S)
    client=client[:client.index('pub(crate) fn emit_tls_constructor_spans')]+EMIT
    name='easytier/src/tunnel/tls_transport.rs';before=(PARENT/'src'/name).read_text()
    after=replace(before,old.CLIENT,client)
    (HERE/'client.patch').write_text(diff(name,before,after)+diff('easytier/src/tunnel/lab_hpke_clock.rs','',(HERE/'native-clock.rs').read_text()))

if __name__=='__main__':generate()
