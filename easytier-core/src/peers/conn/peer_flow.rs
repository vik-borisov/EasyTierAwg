//! Bounded flow bindings retained until idle or their connection closes.

use std::{
    collections::{
        HashMap,
        hash_map::{Entry, RandomState},
    },
    hash::BuildHasher,
    time::{Duration, Instant},
};

use crate::packet::FlowKey;

use super::peer_conn::PeerConnId;

pub(super) struct FlowBinding {
    pub conn_id: PeerConnId,
    pub last_active: Instant,
}

#[derive(Default)]
pub(super) struct FlowBindings {
    hash: RandomState,
    buckets: HashMap<usize, (FlowKey, FlowBinding)>,
    // Keep distinct colliding flows only while the shared binding budget allows it.
    collisions: HashMap<FlowKey, FlowBinding>,
    last_sweep: Option<Instant>,
}

impl FlowBindings {
    pub const BUCKETS: usize = 4096;
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

    pub fn bucket(&self, key: FlowKey) -> usize {
        self.hash.hash_one(key) as usize % Self::BUCKETS
    }

    pub fn len(&self) -> usize {
        self.buckets.len() + self.collisions.len()
    }

    pub fn get_mut(&mut self, bucket: usize, key: FlowKey) -> Option<&mut FlowBinding> {
        if let Some((owner, binding)) = self.buckets.get_mut(&bucket)
            && *owner == key
        {
            return Some(binding);
        }
        self.collisions.get_mut(&key)
    }

    pub fn bind(
        &mut self,
        bucket: usize,
        key: FlowKey,
        conn_id: PeerConnId,
        now: Instant,
        is_live: impl Fn(&PeerConnId) -> bool,
    ) {
        let binding = FlowBinding {
            conn_id,
            last_active: now,
        };
        if let Some(old) = self.get_mut(bucket, key) {
            *old = binding;
            return;
        }
        if self.len() == Self::BUCKETS {
            // A stream of unseen flows at capacity must not cause a full scan per packet.
            if self
                .last_sweep
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
            {
                let keep = |b: &FlowBinding| {
                    now.duration_since(b.last_active) < Self::IDLE_TIMEOUT && is_live(&b.conn_id)
                };
                self.buckets.retain(|_, (_, b)| keep(b));
                self.collisions.retain(|_, b| keep(b));
                self.last_sweep = Some(now);
            }
            if self.len() == Self::BUCKETS {
                return;
            }
        }
        if let Entry::Vacant(slot) = self.buckets.entry(bucket) {
            slot.insert((key, binding));
        } else {
            self.collisions.insert(key, binding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> FlowKey {
        FlowKey {
            src: ([192, 0, 2, 1], port).into(),
            dst: ([192, 0, 2, 2], 443).into(),
            protocol: 6,
        }
    }

    #[test]
    fn saturated_index_reclaims_closed_and_idle_flows_without_evicting_a_live_collision() {
        let mut flows = FlowBindings::default();
        let (old, live) = (PeerConnId::new_v4(), PeerConnId::new_v4());
        let start = Instant::now();
        // The supplied index is deliberately identical for every five-tuple.
        for port in 1..=FlowBindings::BUCKETS as u16 {
            let id = if port == 2 { live } else { old };
            flows.bind(0, key(port), id, start, |_| true);
        }
        let extra = key(u16::MAX);
        flows.bind(0, extra, live, start, |_| true);
        assert_eq!(flows.len(), FlowBindings::BUCKETS);
        assert!(flows.get_mut(0, extra).is_none());
        let resumed = start + Duration::from_secs(2);
        flows.bind(0, extra, live, resumed, |id| *id == live);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows.get_mut(0, key(2)).unwrap().conn_id, live);
        assert_eq!(flows.get_mut(0, extra).unwrap().conn_id, live);

        for port in 3..=FlowBindings::BUCKETS as u16 {
            flows.bind(0, key(port), old, resumed, |_| true);
        }
        flows.get_mut(0, extra).unwrap().last_active = resumed + Duration::from_secs(1);
        let now = resumed + FlowBindings::IDLE_TIMEOUT;
        flows.bind(0, key(1), live, now, |_| true);
        assert!(flows.get_mut(0, key(2)).is_none());
        assert_eq!(flows.get_mut(0, extra).unwrap().conn_id, live);
        assert_eq!(flows.get_mut(0, key(1)).unwrap().conn_id, live);
        assert_eq!(flows.len(), 2);
    }
}
