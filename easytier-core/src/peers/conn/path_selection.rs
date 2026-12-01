//! Selection of the active and standby connection for a remote overlay peer.
use super::{
    path_quality::WINDOW,
    peer_conn::{PeerConn, PeerConnId},
};
use arc_swap::ArcSwapOption;
use dashmap::DashMap;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) type ArcPeerConn = Arc<PeerConn>;
pub(super) type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

pub(super) const DRAIN_PERIOD: Duration = Duration::from_secs(30);
type Clock = crate::foundation::time::Instant;

#[derive(Default)]
pub(super) struct PathSelection {
    pub(super) last_selected: Option<PeerConnId>,
    pub(super) selected_at: Option<Clock>,
    pub(super) reason: &'static str,
    pub(super) last_switch_unix_ms: Option<u64>,
}

pub(crate) struct PathStatus {
    pub active: Option<PeerConnId>,
    pub standby: Option<PeerConnId>,
    pub reason: &'static str,
    pub last_switch_unix_ms: Option<u64>,
}

fn family(scheme: &str) -> &str {
    match scheme {
        "tcp" | "tcp+tls" | "ws" | "wss" | "faketcp" => "tcp",
        "udp" | "udp+quic" | "quic" | "awg" | "wg" => "udp",
        other => other,
    }
}

fn preference(conn: &PeerConn, preferred: &str) -> (bool, bool) {
    (conn.scheme() != preferred, conn.scheme() == "ws")
}

fn preferred_over(candidate: &PeerConn, active: &PeerConn, preferred: &str) -> bool {
    candidate.scheme() == preferred && active.scheme() != preferred
        || active.scheme() == "ws" && candidate.scheme() == "wss" && preferred != "ws"
}

pub(super) fn standby_key(
    conn: &PeerConn,
    active: Option<&PeerConn>,
    preferred: &str,
) -> (bool, u8, (bool, bool), u64, PeerConnId) {
    let (measurement, latency) = conn_selection_key(conn);
    (
        active.is_some_and(|current| family(conn.scheme()) == family(current.scheme())),
        measurement,
        preference(conn, preferred),
        latency,
        conn.get_conn_id(),
    )
}

impl PathSelection {
    fn install(
        &mut self,
        cache: &ArcSwapOption<PeerConn>,
        conn: Option<ArcPeerConn>,
        reason: &'static str,
        now: Clock,
    ) {
        let next_id = conn.as_ref().map(|next| next.get_conn_id());
        let changed = match next_id {
            Some(id) => self.last_selected != Some(id),
            None => self.selected_at.is_some(),
        };
        if changed {
            if self.last_selected.is_some() {
                self.last_switch_unix_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_millis() as u64);
            }
            self.reason = reason;
            self.selected_at = next_id.map(|_| now);
            if let Some(next) = &conn {
                if let Some(old) = cache.load_full() {
                    old.drain_until.store(Some(now + DRAIN_PERIOD));
                }
                next.drain_until.store(None);
                self.last_selected = next_id;
            }
        }
        cache.store(conn);
    }

    pub(super) fn ensure_active(
        &mut self,
        conns: &ConnMap,
        cache: &ArcSwapOption<PeerConn>,
        preferred: &str,
    ) -> Option<ArcPeerConn> {
        if let Some(conn) = cache.load_full()
            && !conn.is_closed()
            && conns.contains_key(&conn.get_conn_id())
        {
            return Some(conn);
        }
        let previous = cache.load_full();
        let selected = conns
            .iter()
            .filter(|c| !c.is_closed())
            .min_by_key(|c| standby_key(c, previous.as_deref(), preferred))
            .map(|c| c.value().clone());
        let reason = if self.last_selected.is_none() {
            "initial"
        } else {
            "connection_closed"
        };
        self.install(cache, selected.clone(), reason, Clock::now());
        selected
    }

    pub(super) fn evaluate(
        &mut self,
        conns: &ConnMap,
        cache: &ArcSwapOption<PeerConn>,
        preferred: &str,
        end: Clock,
        gap: bool,
    ) {
        let Some(active) = self.ensure_active(conns, cache, preferred) else {
            return;
        };
        let mut alternatives = Vec::new();
        for conn in conns.iter().filter(|c| !c.is_closed()) {
            conn.quality.lock().finish_window(end - WINDOW, end, gap);
            if conn.get_conn_id() != active.get_conn_id() {
                alternatives.push(conn.value().clone());
            }
        }
        let Some(age) = self.selected_at.map(|at| end.saturating_duration_since(at)) else {
            return;
        };
        if age < 2 * WINDOW || alternatives.is_empty() {
            return;
        }
        alternatives.sort_by_key(|c| standby_key(c, Some(&active), preferred));
        let old = active.quality.lock();
        let next = alternatives
            .iter()
            .find_map(|candidate| {
                if preferred_over(candidate, &active, preferred) {
                    return None;
                }
                let metrics = candidate.quality.lock();
                metrics
                    .improvement_over(&old)
                    .map(|reason| (candidate.clone(), reason))
            })
            .or_else(|| {
                if age < 6 * WINDOW {
                    return None;
                }
                alternatives
                    .iter()
                    .filter(|c| preferred_over(c, &active, preferred))
                    .find(|c| c.quality.lock().recovered_against(&old))
                    .map(|c| (c.clone(), "preferred_recovered"))
            });
        drop(old);
        if let Some((candidate, reason)) = next {
            if reason == "preferred_recovered" {
                candidate.quality.lock().accept_recovered_baseline();
            }
            self.install(cache, Some(candidate), reason, end);
        }
    }
}

pub(super) fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            2
        } else {
            1
        },
        latency,
    )
}
