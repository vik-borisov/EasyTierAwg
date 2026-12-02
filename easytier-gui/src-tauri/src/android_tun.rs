//! Generation-scoped handoff between VpnService and the shared native TUN.
use std::{
    ffi::c_void,
    os::fd::BorrowedFd,
    sync::{Arc, LazyLock},
};

use easytier::instance::{
    factory::{
        MobileTunConfig, NativeInstanceManager, attach_mobile_tun_fd,
        attach_mobile_tun_source_with_ipv4_policy,
    },
    mobile_tun_source::AndroidTunRegistry,
};
use tokio::sync::Mutex;
use uuid::Uuid;

static REGISTRY: LazyLock<AndroidTunRegistry> = LazyLock::new(AndroidTunRegistry::default);
type Attachment = (Uuid, Arc<NativeInstanceManager>);
static ATTACHMENT: Mutex<Option<Attachment>> = Mutex::const_new(None);

fn uuid(high: i64, low: i64) -> Uuid {
    Uuid::from_u64_pair(high as u64, low as u64)
}

// AndroidTunLifecycle is in the plugin's fixed JVM package, including preview builds.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_plugin_vpnservice_AndroidTunLifecycle_register(
    _env: *mut c_void,
    _class: *mut c_void,
    high: i64,
    low: i64,
    fd: i32,
) -> u8 {
    if fd < 0 {
        return 0;
    }
    // SAFETY: Kotlin retains its ParcelFileDescriptor throughout this synchronous JNI call.
    let descriptor = unsafe { BorrowedFd::borrow_raw(fd) };
    u8::from(REGISTRY.register(uuid(high, low), descriptor).is_ok())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_plugin_vpnservice_AndroidTunLifecycle_revoke(
    _env: *mut c_void,
    _class: *mut c_void,
    high: i64,
    low: i64,
) {
    let id = uuid(high, low);
    // Cancellation reaches the data-plane dispatcher even if the WebView is suspended.
    if REGISTRY.revoke(id) {
        tauri::async_runtime::spawn(async move {
            let mut attached = ATTACHMENT.lock().await;
            if attached.as_ref().is_some_and(|(owner, _)| *owner == id) {
                if let Err(error) = detach(&mut attached).await {
                    eprintln!("Failed to detach revoked Android TUN: {error}");
                }
            }
        });
    }
}

async fn detach(attached: &mut Option<Attachment>) -> anyhow::Result<()> {
    if let Some((_, manager)) = attached.as_ref() {
        attach_mobile_tun_fd(manager.as_ref(), 0, None).await?;
        *attached = None;
    }
    Ok(())
}

pub(super) async fn set_fd(
    id: Option<Uuid>,
    fd: i32,
    manager: Arc<NativeInstanceManager>,
    members: Option<&[Uuid]>,
    route_all_ipv4: bool,
) -> anyhow::Result<MobileTunConfig> {
    let id = id.ok_or_else(|| anyhow::anyhow!("Android VPN interface ID is required"))?;
    let mut attached = ATTACHMENT.lock().await;
    if fd <= 0 {
        if attached.as_ref().is_some_and(|(owner, _)| *owner == id) {
            detach(&mut attached).await?;
        }
        return Ok(MobileTunConfig::default());
    }

    let source = REGISTRY.acquire(id, fd)?;
    if attached.as_ref().is_some_and(|(owner, _)| *owner != id) {
        detach(&mut attached).await?;
    }
    *attached = Some((id, manager.clone()));
    let result = attach_mobile_tun_source_with_ipv4_policy(
        manager.as_ref(),
        source,
        members,
        Some(route_all_ipv4),
    )
    .await?;
    REGISTRY.acquire(id, fd)?; // Check for a concurrent service stop during the attach.
    Ok(result)
}
