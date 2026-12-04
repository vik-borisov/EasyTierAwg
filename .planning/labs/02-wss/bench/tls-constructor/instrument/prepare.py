#!/usr/bin/env python3
"""Generate measurement-only patches from pinned, untouched local source trees."""
import difflib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[5]
RUSTLS = Path('/Users/viborisov/.cargo/registry/src/-c6d0cf3731959a74/rustls-0.23.46')
PARENT = REPO / 'target/dpi-phase2-build/client-setup-probe01/src'

PROBE = r'''//! Bounded laboratory observations of one synchronous TLS constructor.
use std::cell::RefCell;
use std::vec::Vec;

#[derive(Clone, Copy, Debug, Default)]
pub struct Snapshot {
    pub mono_ns: u64,
    pub cpu_ns: u64,
    pub thread_id: u64,
    pub valid: bool,
}

#[derive(Clone, Debug)]
pub struct Span {
    pub stage: &'static str,
    pub parent: &'static str,
    pub seq: usize,
    pub depth: usize,
    pub start: Snapshot,
    pub end: Snapshot,
}

struct State {
    clock: fn() -> Snapshot,
    spans: Vec<Span>,
    stack: Vec<(usize, &'static str, Snapshot)>,
    next: usize,
    invalid: bool,
}

std::thread_local! {
    static ACTIVE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// A synchronous, thread-local scope. It must end before polling any future.
pub struct Guard { _thread: std::marker::PhantomData<std::rc::Rc<()>> }

pub fn activate(clock: fn() -> Snapshot) -> Result<Guard, &'static str> {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        if active.is_some() {
            return Err("nested constructor probe activation");
        }
        *active = Some(State {
            clock, spans: Vec::with_capacity(32), stack: Vec::with_capacity(8),
            next: 0, invalid: false,
        });
        Ok(Guard { _thread: std::marker::PhantomData })
    })
}

impl Guard {
    pub fn finish(self) -> Result<Vec<Span>, &'static str> {
        let result = ACTIVE.with(|active| {
            let mut state = active.borrow_mut().take().ok_or("missing constructor probe")?;
            if state.invalid || !state.stack.is_empty() {
                return Err("invalid constructor probe nesting or capacity");
            }
            state.spans.sort_by_key(|span| span.seq);
            Ok(state.spans)
        });
        drop(self);
        result
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.with(|active| { active.borrow_mut().take(); });
    }
}

/// Observe an operation without changing its arguments, return value or errors.
pub fn measure<T>(stage: &'static str, operation: impl FnOnce() -> T) -> T {
    let token = ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        let state = active.as_mut()?;
        if state.next >= 32 || state.stack.len() >= 8 {
            state.invalid = true;
            return None;
        }
        let seq = state.next;
        state.next += 1;
        let depth = state.stack.len();
        let parent = state.stack.last().map(|(_, name, _)| *name).unwrap_or("root");
        let start = (state.clock)();
        state.stack.push((seq, stage, start));
        Some((seq, depth, parent, start))
    });
    let result = operation();
    if let Some((seq, depth, parent, start)) = token {
        ACTIVE.with(|active| {
            let mut active = active.borrow_mut();
            if let Some(state) = active.as_mut() {
                let end = (state.clock)();
                if state.stack.pop().map(|(id, name, _)| (id, name)) != Some((seq, stage)) {
                    state.invalid = true;
                }
                state.spans.push(Span { stage, parent, seq, depth, start, end });
            }
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn clock() -> Snapshot { Snapshot { mono_ns: 7, cpu_ns: 3, thread_id: 1, valid: true } }

    #[test]
    fn inactive_preserves_return_and_error() {
        assert_eq!(measure("ignored", || 17), 17);
        assert_eq!(measure("ignored", || Err::<(), _>("expected")), Err("expected"));
    }
    #[test]
    fn capture_is_entry_ordered_and_nested() {
        let guard = activate(clock).unwrap();
        let result = measure("constructor", || measure("hello_input", || 23));
        assert_eq!(result, 23);
        let rows = guard.finish().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].seq, rows[0].depth, rows[0].parent), (0, 0, "root"));
        assert_eq!((rows[1].seq, rows[1].depth, rows[1].parent), (1, 1, "constructor"));
        assert_eq!(rows[1].start.thread_id, rows[1].end.thread_id);
    }
    #[test]
    fn nested_activation_fails_without_losing_outer_state() {
        let guard = activate(clock).unwrap();
        assert!(activate(clock).is_err());
        measure("constructor", || ());
        assert_eq!(guard.finish().unwrap().len(), 1);
    }
    #[test]
    fn drop_clears_state_after_unwind() {
        let _ = std::panic::catch_unwind(|| {
            let _guard = activate(clock).unwrap();
            measure("constructor", || panic!("expected"));
        });
        assert!(activate(clock).unwrap().finish().unwrap().is_empty());
    }
    #[test]
    fn capacity_is_bounded_and_fails_closed() {
        let guard = activate(clock).unwrap();
        for _ in 0..33 { measure("test", || ()); }
        assert!(guard.finish().is_err());
        assert!(activate(clock).is_ok());
    }
}
'''

CLIENT = r'''

pub(crate) fn tls_constructor_probe_enabled() -> anyhow::Result<bool> {
    match std::env::var("EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "off" => Ok(false),
        Ok(value) if value == "on" => Ok(true),
        _ => anyhow::bail!("EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE accepts only off or on"),
    }
}

#[cfg(target_os = "linux")]
fn tls_constructor_snapshot() -> rustls::lab_constructor_probe::Snapshot {
    fn read(clock: nix::libc::clockid_t) -> Option<u64> {
        let mut stamp = nix::libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: stamp is valid; both clock identifiers are provided by Linux.
        if unsafe { nix::libc::clock_gettime(clock, &mut stamp) } != 0 { return None; }
        u64::try_from(stamp.tv_sec).ok()?.checked_mul(1_000_000_000)?
            .checked_add(u64::try_from(stamp.tv_nsec).ok()?)
    }
    // SAFETY: SYS_gettid takes no arguments and returns the calling Linux TID.
    let tid = unsafe { nix::libc::syscall(nix::libc::SYS_gettid) };
    let mono = read(nix::libc::CLOCK_MONOTONIC);
    let cpu = read(nix::libc::CLOCK_THREAD_CPUTIME_ID);
    rustls::lab_constructor_probe::Snapshot {
        mono_ns: mono.unwrap_or(0), cpu_ns: cpu.unwrap_or(0),
        thread_id: u64::try_from(tid).unwrap_or(0),
        valid: mono.is_some() && cpu.is_some() && tid > 0,
    }
}

#[cfg(not(target_os = "linux"))]
fn tls_constructor_snapshot() -> rustls::lab_constructor_probe::Snapshot {
    rustls::lab_constructor_probe::Snapshot::default()
}

pub(crate) fn tls_constructor_measure<T>(
    enabled: bool,
    operation: impl FnOnce() -> T,
) -> anyhow::Result<(T, Vec<rustls::lab_constructor_probe::Span>)> {
    if !enabled { return Ok((operation(), Vec::new())); }
    let guard = rustls::lab_constructor_probe::activate(tls_constructor_snapshot)
        .map_err(anyhow::Error::msg)?;
    let result = rustls::lab_constructor_probe::measure("constructor", operation);
    let spans = guard.finish().map_err(anyhow::Error::msg)?;
    Ok((result, spans))
}

pub(crate) fn emit_tls_constructor_spans(
    spans: &[rustls::lab_constructor_probe::Span],
    local_addr: std::net::SocketAddr,
    peer_addr: std::net::SocketAddr,
    require_ech: bool,
) {
    for span in spans {
        let stage = span.stage;
        let parent = span.parent;
        let seq = span.seq;
        let depth = span.depth;
        let start_ns = span.start.mono_ns;
        let end_ns = span.end.mono_ns;
        let cpu_start_ns = span.start.cpu_ns;
        let cpu_end_ns = span.end.cpu_ns;
        let thread_start = span.start.thread_id;
        let thread_end = span.end.thread_id;
        let clock_valid = span.start.valid && span.end.valid && thread_start == thread_end
            && end_ns >= start_ns && cpu_end_ns >= cpu_start_ns;
        let ech = u8::from(require_ech);
        tracing::info!(
            "wss_tls_constructor_probe=stage role=client local_addr={local_addr} peer_addr={peer_addr} ech={ech} stage={stage} parent={parent} seq={seq} depth={depth} clock=CLOCK_MONOTONIC cpu_clock=CLOCK_THREAD_CPUTIME_ID start_ns={start_ns} end_ns={end_ns} cpu_start_ns={cpu_start_ns} cpu_end_ns={cpu_end_ns} thread_start={thread_start} thread_end={thread_end} clock_valid={clock_valid}"
        );
    }
}
'''

def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f'not one exact source match: {old[:90]!r}')
    return text.replace(old, new, 1)

def diff(path, old, new):
    return ''.join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                      fromfile='a/'+path, tofile='b/'+path))

def generate():
    patches = []
    path = 'src/lib.rs'
    old = (RUSTLS/path).read_text()
    new = old + '\n#[cfg(feature = "std")]\n#[doc(hidden)]\n#[allow(missing_docs)]\npub mod lab_constructor_probe;\n'
    patches.append(diff(path, old, new))
    patches.append(diff('src/lab_constructor_probe.rs', '', PROBE))
    path = 'src/client/client_conn.rs'
    old = (RUSTLS/path).read_text()
    new = replace_once(old,
        'let input = ClientHelloInput::new(name, &extra_exts, &mut cx, config)?;',
        'let input = crate::lab_constructor_probe::measure("hello_input", ||\n'
        '            ClientHelloInput::new(name, &extra_exts, &mut cx, config))?;')
    patches.append(diff(path, old, new))
    path = 'src/client/hs.rs'
    old = (RUSTLS/path).read_text()
    new = replace_once(old,
        'Some(tls13::initial_key_share(\n                &self.config,\n                &self.server_name,\n                &mut cx.common.kx_state,\n            )?)',
        'Some(crate::lab_constructor_probe::measure("initial_key_share", ||\n'
        '                tls13::initial_key_share(&self.config, &self.server_name, &mut cx.common.kx_state))?)')
    new = replace_once(new,
        'Some(ech_config.state(self.server_name.clone(), &self.config)?)',
        'Some(crate::lab_constructor_probe::measure("ech_state", ||\n'
        '                    ech_config.state(self.server_name.clone(), &self.config))?)')
    old_emit = '''        emit_client_hello_for_retry(
            transcript_buffer,
            None,
            key_share,
            extra_exts,
            None,
            self,
            cx,
            ech_state,
        )'''
    new = replace_once(new, old_emit,
        '        crate::lab_constructor_probe::measure("emit_client_hello", || {\n'+old_emit+'\n        })')
    new = replace_once(new,
        'chp_payload = ech_state.ech_hello(chp_payload, retryreq, &tls13_session)?;',
        'chp_payload = crate::lab_constructor_probe::measure("ech_hello", ||\n'
        '                ech_state.ech_hello(chp_payload, retryreq, &tls13_session))?;')
    patches.append(diff(path, old, new))
    path = 'src/client/ech.rs'
    old = (RUSTLS/path).read_text()
    new = replace_once(old, '''        let (enc, sender) = config.suite.setup_sealer(
            &config.hpke_info(),
            &HpkePublicKey(key_config.public_key.0.clone()),
        )?;''', '''        let (enc, sender) = crate::lab_constructor_probe::measure("hpke_setup", || {
            config.suite.setup_sealer(
                &config.hpke_info(),
                &HpkePublicKey(key_config.public_key.0.clone()),
            )
        })?;''')
    new = replace_once(new, '''        let payload = self
            .sender
            .seal(&outer_hello.get_encoding(), &encoded_inner_hello)?;''',
        '''        let payload = crate::lab_constructor_probe::measure("hpke_seal", || {
            self.sender.seal(&outer_hello.get_encoding(), &encoded_inner_hello)
        })?;''')
    patches.append(diff(path, old, new))
    (HERE/'rustls.patch').write_text(''.join(patches))
    patches = []
    path = 'easytier/src/tunnel/tls_transport.rs'
    old = (PARENT/path).read_text()
    patches.append(diff(path, old, old+CLIENT))
    path = 'easytier/src/tunnel/websocket.rs'
    old = (PARENT/path).read_text()
    new = replace_once(old,
        '''        let handshake = super::tls_transport::client_probe_measure(
            &mut client_probe,
            "connect_constructor",
            || tls.connect(server_name, stream),
        );''',
        '''        let constructor_probe = super::tls_transport::tls_constructor_probe_enabled()?;
        let (handshake, constructor_spans) = super::tls_transport::client_probe_measure(
            &mut client_probe,
            "connect_constructor",
            || super::tls_transport::tls_constructor_measure(constructor_probe, || tls.connect(server_name, stream)),
        )?;''')
    new = replace_once(new, '''        MaybeTlsStream::Rustls(connection)''',
        '''        super::tls_transport::emit_tls_constructor_spans(
            &constructor_spans, local_addr, resolved_remote_addr, require_ech);
        MaybeTlsStream::Rustls(connection)''')
    patches.append(diff(path, old, new))
    (HERE/'client.patch').write_text(''.join(patches))

if __name__ == '__main__':
    generate()
