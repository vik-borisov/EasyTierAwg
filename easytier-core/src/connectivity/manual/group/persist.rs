use super::*;
use crate::connectivity::manual::history::HistoryRecord;

#[derive(Default)]
pub(super) struct GroupHistory {
    pub(super) ordered: Vec<Url>,
    pub(super) preferred: Option<Url>,
    pub(super) key: Vec<u8>,
    pub(super) dirty: bool,
    network: Option<String>,
    last_active: Option<Url>,
    loaded: bool,
    reading: bool,
    writing: bool,
}

impl GroupHistory {
    pub(super) fn path_changed(&mut self) {
        let writing = self.writing;
        *self = Self {
            writing,
            ..Self::default()
        };
    }
}

struct ReadGuard(Arc<PeerGroup>, u64);

impl Drop for ReadGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        if state.path_epoch == self.1 {
            state.history.reading = false;
        }
    }
}

struct WriteGuard(Arc<PeerGroup>);

impl Drop for WriteGuard {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().history.writing = false;
    }
}

impl PeerGroup {
    pub(super) fn prepare_history<H: ManualConnectorHost>(
        self: &Arc<Self>,
        data: &Arc<ManualConnectorData<H>>,
        state: &mut GroupState,
        active: Option<PeerConnId>,
        tasks: &mut JoinSet<()>,
    ) -> bool {
        let Some(store) = &data.history else {
            return true;
        };
        if !state.history.loaded {
            if !state.history.reading {
                state.history.reading = true;
                let guard = ReadGuard(self.clone(), state.path_epoch);
                let data = data.clone();
                let store = store.clone();
                tasks.spawn(async move {
                    let network = time::timeout(STAGGER, data.host.current_interface_addrs())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .and_then(network_signature);
                    let pin = data.options.peer_pins.get(&guard.0.primary).cloned();
                    let primary = guard.0.primary.clone();
                    let key = network.clone();
                    let record = tokio::task::spawn_blocking(move || {
                        store.get(&primary, pin.as_deref(), key.as_deref())
                    })
                    .await
                    .ok()
                    .flatten();
                    {
                        let mut state = guard.0.state.lock().unwrap();
                        if state.path_epoch == guard.1 {
                            if let Some(record) = record
                                && record.public_key.len() == 32
                                && (state.remote_key.is_empty()
                                    || state.remote_key == record.public_key)
                            {
                                state.history.ordered = record
                                    .ordered
                                    .into_iter()
                                    .filter(|url| {
                                        is_network_candidate(url)
                                            && !is_manual_endpoint_scheme(url.scheme())
                                            && validate_manual_url(url).is_ok()
                                            && guard.0.accepts_transport(url)
                                    })
                                    .take(MAX_LEARNED_ENDPOINTS)
                                    .collect();
                                state.history.preferred = record.last.filter(|url| {
                                    network.is_some() && state.history.ordered.contains(url)
                                });
                                state.history.key = record.public_key;
                            }
                            state.history.network = network;
                            state.history.loaded = true;
                        }
                    }
                    drop(guard);
                });
            }
            return false;
        }
        if let Some((url, _)) = state.live.iter().find(|(_, id)| active == Some(**id))
            && state.history.last_active.as_ref() != Some(url)
        {
            state.history.last_active = Some(url.clone());
            state.history.dirty = true;
        }
        if state.history.dirty
            && !state.history.writing
            && state.authenticated
            && state.remote_key.len() == 32
        {
            let current = self.candidates(state);
            let mut ordered: Vec<_> = state
                .confirmed
                .iter()
                .filter(|url| current.contains(url))
                .cloned()
                .collect();
            for url in &state.advertised {
                if !ordered.contains(url) {
                    ordered.push(url.clone());
                }
            }
            state.history.dirty = false;
            state.history.writing = true;
            let record = HistoryRecord {
                public_key: state.remote_key.clone(),
                ordered,
                last: state.history.last_active.clone(),
            };
            let store = store.clone();
            let primary = self.primary.clone();
            let network = state.history.network.clone();
            let pin = data.options.peer_pins.get(&primary).cloned();
            let guard = WriteGuard(self.clone());
            tasks.spawn(async move {
                let _ = tokio::task::spawn_blocking(move || {
                    store.save(&primary, pin.as_deref(), network.as_deref(), record);
                    drop(guard);
                })
                .await;
            });
        }
        true
    }
}
