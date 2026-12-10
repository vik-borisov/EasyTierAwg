use std::collections::BTreeMap;

use crate::config::PeerId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Settings {
    pub group: String,
    pub probe_url: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub settings: Option<Settings>,
    pub active: Option<PeerId>,
    pub candidates: BTreeMap<PeerId, &'static str>,
}

#[cfg(all(feature = "proxy-smoltcp-stack", feature = "endpoint-discovery"))]
pub(super) mod monitor {
    use std::{
        sync::{Arc, Weak},
        time::Duration,
    };

    use tokio::task::{AbortHandle, JoinSet};
    use tokio_util::sync::CancellationToken;
    use url::Url;

    use super::*;
    use crate::{
        foundation::time::{Instant, interval},
        gateway::DataPlaneRuntime,
        host::dns::DnsResolver,
        instance::CoreInstanceHost,
        peers::peer_manager::PeerManagerCore,
    };

    const REFRESH_INTERVAL: Duration = Duration::from_millis(200);
    const PROBE_INTERVAL: Duration = Duration::from_secs(10);
    const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_CONCURRENT_PROBES: usize = 4;

    #[derive(Clone, Copy)]
    enum ProbeStatus {
        Checking,
        Healthy,
        Failed,
    }

    impl ProbeStatus {
        fn as_str(self) -> &'static str {
            match self {
                Self::Checking => "checking",
                Self::Healthy => "healthy",
                Self::Failed => "failed",
            }
        }
    }

    struct Candidate {
        hops: u32,
        next_probe: Instant,
        last_probe: ProbeStatus,
        failures: u8,
        healthy: bool,
        probe: Option<AbortHandle>,
    }

    impl Candidate {
        fn new(hops: u32, now: Instant) -> Self {
            Self {
                hops,
                next_probe: now,
                last_probe: ProbeStatus::Checking,
                failures: 0,
                healthy: false,
                probe: None,
            }
        }

        fn complete(&mut self, success: bool) {
            self.probe = None;
            if success {
                self.failures = 0;
                self.healthy = true;
                self.last_probe = ProbeStatus::Healthy;
            } else {
                self.failures = self.failures.saturating_add(1);
                self.healthy &= self.failures < 2;
                self.last_probe = ProbeStatus::Failed;
            }
        }
    }

    #[derive(Default)]
    struct State {
        candidates: BTreeMap<PeerId, Candidate>,
        active: Option<PeerId>,
        route_candidates: Option<Arc<[(PeerId, u32)]>>,
    }

    impl State {
        fn reconcile(&mut self, routes: Arc<[(PeerId, u32)]>, now: Instant) -> bool {
            let previous = self.route_candidates.replace(routes.clone());
            if previous
                .is_some_and(|previous| Arc::ptr_eq(&previous, &routes) || previous == routes)
            {
                return false;
            }

            let routes: BTreeMap<_, _> = routes.iter().copied().collect();
            self.candidates.retain(|peer_id, candidate| {
                if let Some(hops) = routes.get(peer_id) {
                    candidate.hops = *hops;
                    return true;
                }
                if let Some(probe) = candidate.probe.take() {
                    probe.abort();
                }
                false
            });
            for (peer_id, hops) in routes {
                self.candidates
                    .entry(peer_id)
                    .or_insert_with(|| Candidate::new(hops, now));
            }
            true
        }

        fn select(&mut self) {
            let previous = self.active;
            if previous
                .and_then(|peer_id| self.candidates.get(&peer_id))
                .is_some_and(|candidate| candidate.healthy)
            {
                return;
            }
            self.active = self
                .candidates
                .iter()
                .filter(|(_, candidate)| candidate.healthy)
                .min_by_key(|(peer_id, candidate)| (candidate.hops, **peer_id))
                .map(|(peer_id, _)| *peer_id);
            if previous != self.active {
                let reason = match previous {
                    Some(peer) if self.candidates.contains_key(&peer) => "probe_failure",
                    Some(_) => "candidate_withdrawn",
                    None => "candidate_healthy",
                };
                tracing::info!(old_peer_id = ?previous, new_peer_id = ?self.active, reason, "automatic IPv4 exit changed");
            }
        }

        fn publish(&self, manager: &PeerManagerCore, settings: Option<&Settings>) {
            manager.publish_auto_exit(Snapshot {
                settings: settings.cloned(),
                active: self.active,
                candidates: self
                    .candidates
                    .iter()
                    .map(|(peer_id, candidate)| (*peer_id, candidate.last_probe.as_str()))
                    .collect(),
            });
        }
    }

    pub(in crate::peers) async fn run<H: CoreInstanceHost>(
        manager: Weak<PeerManagerCore>,
        data_plane: std::sync::Arc<DataPlaneRuntime<H>>,
        dns: std::sync::Arc<dyn DnsResolver>,
        cancel: CancellationToken,
    ) {
        let mut tick = interval(REFRESH_INTERVAL);
        let mut state = State::default();
        let mut settings: Option<Settings> = None;
        let mut probe_url = None;
        let mut probes = JoinSet::new();
        loop {
            let completed = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                result = probes.join_next_with_id(), if !probes.is_empty() => result,
                _ = tick.tick() => None,
            };
            let Some(manager) = manager.upgrade() else {
                return;
            };
            let updated = manager.auto_exit_settings().await;
            let policy_changed = updated != settings;
            if policy_changed {
                if state.active.is_some() {
                    tracing::info!(old_peer_id = ?state.active, new_peer_id = ?Option::<PeerId>::None, reason = "policy_changed", "automatic IPv4 exit changed");
                }
                probes.abort_all();
                state = State::default();
                probe_url = updated
                    .as_ref()
                    .and_then(|policy| Url::parse(&policy.probe_url).ok());
                settings = updated;
            }
            let Some(policy) = &settings else {
                if policy_changed {
                    state.publish(&manager, None);
                }
                continue;
            };
            let now = Instant::now();
            let routes_changed = state.reconcile(
                manager
                    .get_route()
                    .exit_node_ipv4_candidate_snapshot(&policy.group)
                    .await,
                now,
            );
            let probe_changed = match completed {
                Some(Ok((task_id, (peer_id, success)))) => {
                    if let Some(candidate) = state.candidates.get_mut(&peer_id)
                        && candidate
                            .probe
                            .as_ref()
                            .is_some_and(|probe| probe.id() == task_id)
                    {
                        candidate.complete(success);
                        true
                    } else {
                        false
                    }
                }
                Some(Err(error)) if !error.is_cancelled() => {
                    tracing::warn!(%error, "IPv4 exit probe task failed unexpectedly");
                    if let Some(candidate) = state.candidates.values_mut().find(|candidate| {
                        candidate
                            .probe
                            .as_ref()
                            .is_some_and(|probe| probe.id() == error.id())
                    }) {
                        candidate.complete(false);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if policy_changed || routes_changed || probe_changed {
                state.select();
                state.publish(&manager, settings.as_ref());
            }

            let Some(url) = &probe_url else {
                continue;
            };
            let mut due: Vec<_> = state
                .candidates
                .iter()
                .filter(|(_, candidate)| candidate.probe.is_none() && candidate.next_probe <= now)
                .map(|(peer_id, candidate)| (candidate.next_probe, *peer_id))
                .collect();
            due.sort_unstable();
            for (_, peer_id) in due
                .into_iter()
                .take(MAX_CONCURRENT_PROBES.saturating_sub(probes.len()))
            {
                let candidate = state.candidates.get_mut(&peer_id).unwrap();
                let data_plane = data_plane.clone();
                let dns = dns.clone();
                let url = url.clone();
                candidate.next_probe = now + PROBE_INTERVAL;
                candidate.probe = Some(probes.spawn(async move {
                    let result = data_plane
                        .exit_node_probe(peer_id, &url, dns.as_ref(), PROBE_TIMEOUT)
                        .await;
                    if let Err(error) = &result {
                        tracing::debug!(peer_id, error = %error, "IPv4 exit probe failed");
                    }
                    (peer_id, result.is_ok())
                }));
            }
        }
        probes.shutdown().await;
        if let Some(manager) = manager.upgrade() {
            manager.publish_auto_exit(Snapshot::default());
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn checks_health_then_selects_and_keeps_a_healthy_active_gateway() {
            let mut state = State::default();
            let routes: Arc<[_]> = Arc::from([(3, 1), (2, 1), (1, 2)]);
            assert!(state.reconcile(routes.clone(), Instant::now()));
            assert!(!state.reconcile(routes.clone(), Instant::now()));
            state.select();
            assert_eq!(state.active, None);
            for candidate in state.candidates.values_mut() {
                candidate.complete(true);
            }
            state.select();
            assert_eq!(state.active, Some(2));
            state.candidates.get_mut(&2).unwrap().complete(false);
            state.select();
            assert_eq!(state.active, Some(2));
            state.candidates.get_mut(&2).unwrap().complete(false);
            state.select();
            assert_eq!(state.active, Some(3));
            state.candidates.get_mut(&2).unwrap().complete(true);
            state.select();
            assert_eq!(state.active, Some(3));
            assert!(state.reconcile(Arc::from([(2, 1), (1, 2)]), Instant::now()));
            state.select();
            assert_eq!(state.active, Some(2));
            assert!(state.reconcile(Arc::from([]), Instant::now()));
            state.select();
            assert_eq!(state.active, None);
            state.reconcile(routes, Instant::now());
            state.select();
            assert_eq!(state.active, None);
        }
    }
}
