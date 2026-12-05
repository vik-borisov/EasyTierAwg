use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

const TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct HistoryRecord {
    pub public_key: Vec<u8>,
    pub ordered: Vec<Url>,
    pub last: Option<Url>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    updated: u64,
    record: HistoryRecord,
    networks: BTreeMap<String, (u64, Url)>,
}

#[derive(Clone, Debug)]
pub(super) struct TransportHistory(PathBuf);

impl TransportHistory {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    fn path(&self, primary: &Url, pin: Option<&str>) -> PathBuf {
        let mut digest = Sha256::new();
        digest.update(primary.as_str().as_bytes());
        digest.update([0]);
        digest.update(pin.unwrap_or_default().as_bytes());
        self.0.join(format!("{:x}.json", digest.finalize()))
    }

    fn read(&self, primary: &Url, pin: Option<&str>) -> Option<Stored> {
        let mut bytes = Vec::new();
        fs::File::open(self.path(primary, pin))
            .ok()?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_BYTES {
            return None;
        }
        let stored: Stored = serde_json::from_slice(&bytes).ok()?;
        let age = now().checked_sub(stored.updated)?;
        (age <= TTL.as_secs() && stored.record.public_key.len() == 32).then_some(stored)
    }

    pub fn get(
        &self,
        primary: &Url,
        pin: Option<&str>,
        network: Option<&str>,
    ) -> Option<HistoryRecord> {
        let stored = self.read(primary, pin)?;
        let mut record = stored.record;
        record.ordered.retain(cacheable);
        record.ordered.truncate(64);
        record.last = network
            .and_then(|key| stored.networks.get(&hash_network(key)))
            .filter(|(at, uri)| {
                now().saturating_sub(*at) <= TTL.as_secs() && record.ordered.contains(uri)
            })
            .map(|(_, uri)| uri.clone());
        Some(record)
    }

    pub fn save(
        &self,
        primary: &Url,
        pin: Option<&str>,
        network: Option<&str>,
        mut record: HistoryRecord,
    ) {
        if record.public_key.len() != 32 {
            return;
        }
        record.ordered.retain(cacheable);
        record.ordered.truncate(64);
        if record.ordered.is_empty() {
            return;
        }
        let mut networks = self
            .read(primary, pin)
            .filter(|s| s.record.public_key == record.public_key)
            .map(|s| s.networks)
            .unwrap_or_default();
        if let (Some(key), Some(last)) = (network, record.last.take())
            && record.ordered.contains(&last)
        {
            networks.insert(hash_network(key), (now(), last));
        }
        while networks.len() > 8 {
            let oldest = networks
                .iter()
                .min_by_key(|(_, (at, _))| at)
                .unwrap()
                .0
                .clone();
            networks.remove(&oldest);
        }
        let stored = Stored {
            updated: now(),
            record,
            networks,
        };
        let result = (|| -> std::io::Result<()> {
            fs::create_dir_all(&self.0)?;
            let temp = self.0.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut file = opts.open(&temp)?;
            let write = (|| {
                file.write_all(&serde_json::to_vec(&stored)?)?;
                drop(file);
                fs::rename(&temp, self.path(primary, pin))
            })();
            if write.is_err() {
                let _ = fs::remove_file(temp);
            }
            write
        })();
        if let Err(error) = result {
            tracing::debug!(%error, "could not save peer transport history");
        }
    }
}

fn hash_network(key: &str) -> String {
    format!("{:x}", Sha256::digest(key.as_bytes()))
}

fn cacheable(url: &Url) -> bool {
    matches!(
        url.scheme(),
        "awg" | "wg" | "quic" | "wss" | "ws" | "tcp" | "udp" | "tcp+tls" | "udp+quic" | "faketcp"
    ) && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && (url.query().is_none()
            || url.scheme() == "awg"
                && matches!(url.query(), Some("profile=plain" | "profile=quic"))
            || url.scheme() == "quic"
                && crate::connectivity::protocol::quic_peer_requests_v2(url).is_ok())
        && (url.fragment().is_none() || crate::connectivity::protocol::is_verified_wss_url(url))
        && url.as_str().len() <= 1024
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reserved_verified_wss_fragment_is_cacheable() {
        assert!(cacheable(
            &"wss://edge.example:443/#easytier-tls=verify"
                .parse()
                .unwrap()
        ));
        assert!(!cacheable(
            &"wss://edge.example:443/#anything-else".parse().unwrap()
        ));
        assert!(!cacheable(
            &"tcp://edge.example:443/#easytier-tls=verify"
                .parse()
                .unwrap()
        ));
    }

    #[test]
    fn native_quic_uri_explicit_version_survives_reloading_peer_history() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let history = TransportHistory::new(dir.clone());
        let peer: Url = "quic://vpn.example:11012?version=2".parse().unwrap();
        let listener: Url = "quic://vpn.example:11012?allow_v2=true".parse().unwrap();
        history.save(
            &peer,
            None,
            Some("network"),
            HistoryRecord {
                public_key: vec![3; 32],
                ordered: vec![listener, peer.clone()],
                last: Some(peer.clone()),
            },
        );
        let restored = TransportHistory::new(dir.clone())
            .get(&peer, None, Some("network"))
            .unwrap();
        assert_eq!(restored.ordered, std::slice::from_ref(&peer));
        assert_eq!(restored.last, Some(peer));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn history_restores_verified_endpoints_and_only_ranks_the_matching_network() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let history = TransportHistory::new(dir.clone());
        let seed: Url = "awg://vpn.example:11011".parse().unwrap();
        let wss: Url = "wss://vpn.example:24443/".parse().unwrap();
        history.save(
            &seed,
            Some("known-key"),
            Some("cellular"),
            HistoryRecord {
                public_key: vec![3; 32],
                ordered: vec![
                    seed.clone(),
                    wss.clone(),
                    "wss://vpn.example/?token=secret".parse().unwrap(),
                ],
                last: Some(wss.clone()),
            },
        );
        let restored = history
            .get(&seed, Some("known-key"), Some("cellular"))
            .unwrap();
        assert_eq!(restored.ordered, [seed.clone(), wss.clone()]);
        assert_eq!(restored.last, Some(wss));
        assert!(
            history
                .get(&seed, Some("rotated-key"), Some("cellular"))
                .is_none()
        );
        assert!(
            history
                .get(&seed, Some("known-key"), Some("wifi"))
                .unwrap()
                .last
                .is_none()
        );
        assert!(
            history
                .get(&seed, Some("known-key"), None)
                .unwrap()
                .last
                .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
