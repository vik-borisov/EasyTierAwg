//! Android may tear down a VPN while the WebView (and its listeners) is suspended.
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub enum MobileTunSource {
    /// Platform-owned descriptor used by the existing mobile APIs.
    Borrowed(RawFd),
    /// A single Android VpnService generation.
    Android(Arc<AndroidTunLease>),
}

#[derive(Debug)]
pub struct AndroidTunLease {
    descriptor: Mutex<Option<Arc<OwnedFd>>>,
    revoked: CancellationToken,
}

impl AndroidTunLease {
    fn new(descriptor: BorrowedFd<'_>) -> std::io::Result<Self> {
        Ok(Self {
            descriptor: Mutex::new(Some(Arc::new(descriptor.try_clone_to_owned()?))),
            revoked: CancellationToken::new(),
        })
    }

    fn revoke(&self) {
        self.descriptor.lock().unwrap().take();
        self.revoked.cancel();
    }
}

#[derive(Default)]
pub struct AndroidTunRegistry(Mutex<Option<(uuid::Uuid, RawFd, Arc<AndroidTunLease>)>>);

impl AndroidTunRegistry {
    pub fn register(&self, id: uuid::Uuid, descriptor: BorrowedFd<'_>) -> anyhow::Result<()> {
        let mut current = self.0.lock().unwrap();
        anyhow::ensure!(
            current.is_none(),
            "An Android VPN interface is already registered"
        );
        let lease = Arc::new(AndroidTunLease::new(descriptor)?);
        *current = Some((id, descriptor.as_raw_fd(), lease));
        Ok(())
    }

    pub fn acquire(&self, id: uuid::Uuid, fd: RawFd) -> anyhow::Result<MobileTunSource> {
        let current = self.0.lock().unwrap();
        let (_, _, lease) = current
            .as_ref()
            .filter(|(owner, original, _)| *owner == id && *original == fd)
            .ok_or_else(|| anyhow::anyhow!("Android VPN interface is no longer available"))?;
        Ok(MobileTunSource::Android(lease.clone()))
    }

    pub fn revoke(&self, id: uuid::Uuid) -> bool {
        let mut current = self.0.lock().unwrap();
        if current.as_ref().is_some_and(|(owner, _, _)| *owner == id) {
            current.take().unwrap().2.revoke();
            return true;
        }
        false
    }
}

impl MobileTunSource {
    #[cfg(mobile)]
    pub(crate) fn is_detach(&self) -> bool {
        matches!(self, Self::Borrowed(fd) if *fd <= 0)
    }

    pub(crate) fn open(&self) -> anyhow::Result<(RawFd, Option<Arc<OwnedFd>>)> {
        match self {
            Self::Borrowed(fd) => Ok((*fd, None)),
            Self::Android(lease) => {
                let owner = lease
                    .descriptor
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("Android VPN interface was revoked"))?;
                Ok((owner.as_raw_fd(), Some(owner)))
            }
        }
    }

    pub(crate) fn revocation(&self) -> Option<CancellationToken> {
        match self {
            Self::Android(lease) => Some(lease.revoked.clone()),
            Self::Borrowed(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::{fd::AsFd, unix::net::UnixStream},
    };

    #[test]
    fn late_callbacks_cannot_claim_or_close_a_reused_descriptor() {
        let registry = AndroidTunRegistry::default();
        let (source, peer) = UnixStream::pair().unwrap();
        let old = uuid::Uuid::from_u128(1);
        let new = uuid::Uuid::from_u128(2);
        registry.register(old, source.as_fd()).unwrap();
        assert!(registry.acquire(old, peer.as_raw_fd()).is_err());
        assert!(registry.register(new, source.as_fd()).is_err());
        let queued = registry.acquire(old, source.as_raw_fd()).unwrap();
        assert!(registry.revoke(old));
        registry.register(new, source.as_fd()).unwrap();
        assert!(!registry.revoke(old));
        assert!(queued.open().is_err());
        assert!(registry.acquire(old, source.as_raw_fd()).is_err());
        assert!(
            registry
                .acquire(new, source.as_raw_fd())
                .unwrap()
                .open()
                .is_ok()
        );
    }

    #[test]
    fn revocation_rejects_pending_opens_and_releases_fd_after_last_reader() {
        let (original, mut peer) = UnixStream::pair().unwrap();
        let lease = Arc::new(AndroidTunLease::new(original.as_fd()).unwrap());
        let source = MobileTunSource::Android(lease.clone());
        let (_, reader) = source.open().unwrap();
        drop(original);
        lease.revoke();
        assert!(source.open().is_err());
        assert!(source.revocation().unwrap().is_cancelled());
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(reader);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}
