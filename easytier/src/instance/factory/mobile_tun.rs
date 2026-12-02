#[cfg(any(mobile, test))]
use std::collections::BTreeSet;

#[cfg(mobile)]
use super::{NativeInstanceManager, NativeInstanceRuntimeHost};
#[cfg(any(mobile, test))]
use crate::instance::shared_virtual_nic::{
    SharedIfConfig, SharedIfConfigClaims, SharedIfConfigConflict, SharedIpv4Route,
};
#[cfg(mobile)]
use easytier_core::instance::CoreInstanceState;

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct MobileTunConfig {
    pub instance_ids: Vec<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_default_instance_id: Option<uuid::Uuid>,
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub dns: Option<String>,
    pub rejected: Vec<MobileTunMemberError>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct MobileTunMemberError {
    pub instance_id: uuid::Uuid,
    pub error: String,
}

#[cfg(any(mobile, test))]
struct MobileTunMember {
    instance_id: uuid::Uuid,
    claims: SharedIfConfigClaims,
    current_claims: Option<SharedIfConfigClaims>,
    dns: bool,
    ipv4_exit: bool,
}

#[cfg(any(mobile, test))]
fn magic_dns_route() -> SharedIpv4Route {
    SharedIpv4Route::new(
        crate::instance::dns_server::MAGIC_DNS_FAKE_IP
            .parse()
            .unwrap(),
        32,
        Some(1),
    )
}

#[cfg(any(mobile, test))]
fn comparable_claims(mut claims: SharedIfConfigClaims) -> SharedIfConfigClaims {
    claims.mtu = None;
    let magic_dns = magic_dns_route();
    claims
        .ipv4_routes
        .retain(|route| route.address != magic_dns.address || route.prefix != magic_dns.prefix);
    claims
}

#[cfg(any(mobile, test))]
fn select_members(
    mut members: Vec<MobileTunMember>,
    mut rejected: Vec<MobileTunMemberError>,
    android_route_all_ipv4: Option<bool>,
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    let default_owner = android_route_all_ipv4
        .and_then(|full| apply_android_ipv4_policy(&mut members, &mut rejected, full));
    // Reserve the requested default first. Otherwise, preserve attached members.
    members.sort_by_key(|member| {
        let unchanged = member.current_claims.as_ref().is_some_and(|current| {
            comparable_claims(current.clone()) == comparable_claims(member.claims.clone())
        });
        (Some(member.instance_id) != default_owner, !unchanged)
    });
    let mut ifcfg = SharedIfConfig::default();
    let mut accepted = Vec::new();
    for member in members {
        let mut claims = member.claims.clone();
        if member.dns {
            claims.ipv4_routes.insert(magic_dns_route());
        }
        if let Err(error) = ifcfg.ensure_disjoint(member.instance_id, &claims) {
            rejected.push(MobileTunMemberError {
                instance_id: member.instance_id,
                error: error.to_string(),
            });
            continue;
        }
        ifcfg.apply_member_claims(member.instance_id, claims);
        accepted.push(member);
    }
    (accepted, rejected)
}

#[cfg(any(mobile, test))]
fn apply_android_ipv4_policy(
    members: &mut Vec<MobileTunMember>,
    rejected: &mut Vec<MobileTunMemberError>,
    route_all_ipv4: bool,
) -> Option<uuid::Uuid> {
    let mut candidates = Vec::new();
    let mut exits = Vec::new();
    for member in members.iter_mut() {
        let claims = &mut member.claims;
        if !claims.ipv4_addresses.is_empty() {
            candidates.push(member.instance_id);
            if member.ipv4_exit || claims.ipv4_routes.iter().any(|route| route.prefix == 0) {
                exits.push(member.instance_id);
            }
        }
        claims.ipv4_routes.retain(|route| route.prefix != 0);
        // A /0 interface address would itself install a connected default route.
        claims.ipv4_addresses = claims
            .ipv4_addresses
            .iter()
            .map(|ip| {
                if ip.network_length() == 0 {
                    cidr::Ipv4Inet::new_host(ip.address())
                } else {
                    *ip
                }
            })
            .collect();
    }
    if !route_all_ipv4 || members.is_empty() {
        return None;
    }
    let owner = match (candidates.as_slice(), exits.as_slice()) {
        ([id], _) | (_, [id]) => *id,
        _ => {
            let reason = if candidates.is_empty() {
                "Full IPv4 routing requires a profile with an IPv4 address"
            } else {
                "Full IPv4 routing requires one unambiguous IPv4 profile on the shared VPN"
            };
            rejected.extend(members.drain(..).map(|member| MobileTunMemberError {
                instance_id: member.instance_id,
                error: reason.to_owned(),
            }));
            return None;
        }
    };
    let member = members
        .iter_mut()
        .find(|member| member.instance_id == owner)?;
    member.claims.android_ipv4_default = true;
    member.claims.ipv4_routes.insert(SharedIpv4Route::new(
        std::net::Ipv4Addr::UNSPECIFIED,
        0,
        None,
    ));
    Some(owner)
}

#[cfg(any(mobile, test))]
fn config_for_members(
    members: &[MobileTunMember],
    rejected: Vec<MobileTunMemberError>,
) -> MobileTunConfig {
    let mut config = MobileTunConfig {
        rejected,
        ..Default::default()
    };
    let mut addresses = BTreeSet::new();
    let mut routes = BTreeSet::new();
    for member in members {
        config.instance_ids.push(member.instance_id);
        if member.claims.android_ipv4_default {
            config.ipv4_default_instance_id = Some(member.instance_id);
        }
        for address in &member.claims.ipv4_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for address in &member.claims.ipv6_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for route in &member.claims.ipv4_routes {
            if let Ok(route) = cidr::Ipv4Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        for route in &member.claims.ipv6_routes {
            if let Ok(route) = cidr::Ipv6Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        if member.dns {
            config.dns = Some(crate::instance::dns_server::MAGIC_DNS_FAKE_IP.to_owned());
            routes.insert(format!(
                "{}/32",
                crate::instance::dns_server::MAGIC_DNS_FAKE_IP
            ));
        }
    }
    config.instance_ids.sort();
    config.addresses = addresses.into_iter().collect();
    config.routes = routes.into_iter().collect();
    config
}

#[cfg(mobile)]
async fn collect_members(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
    android_route_all_ipv4: Option<bool>,
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    let mut members = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = BTreeSet::new();
    for &instance_id in instance_ids {
        if !seen.insert(instance_id) {
            continue;
        }
        let instance = manager.instance(instance_id);
        let runtime = instance
            .as_ref()
            .filter(|instance| instance.state() == CoreInstanceState::Running)
            .and_then(|instance| instance.runtime_host::<NativeInstanceRuntimeHost>())
            .filter(|runtime| runtime.tun_enabled());
        let Some(runtime) = runtime else {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is not running".to_owned(),
            });
            continue;
        };
        let (claims, current_claims, dns) = runtime
            .mobile_tun_claims(&instance.as_ref().unwrap().packet_plane())
            .await;
        members.push(MobileTunMember {
            instance_id,
            claims,
            current_claims,
            dns,
            ipv4_exit: android_route_all_ipv4 == Some(true) && runtime.has_ipv4_exit_config(),
        });
    }
    select_members(members, rejected, android_route_all_ipv4)
}

#[cfg(mobile)]
pub async fn get_mobile_tun_config(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
) -> MobileTunConfig {
    get_mobile_tun_config_with_ipv4_policy(manager, instance_ids, None).await
}

#[cfg(mobile)]
pub async fn get_mobile_tun_config_with_ipv4_policy(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
    android_route_all_ipv4: Option<bool>,
) -> MobileTunConfig {
    let (members, rejected) = collect_members(manager, instance_ids, android_route_all_ipv4).await;
    config_for_members(&members, rejected)
}

#[cfg(any(mobile, test))]
fn is_claim_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|error| error.is::<SharedIfConfigConflict>())
}

#[cfg(mobile)]
pub async fn attach_mobile_tun_fd(
    manager: &NativeInstanceManager,
    fd: i32,
    instance_ids: Option<&[uuid::Uuid]>,
) -> anyhow::Result<MobileTunConfig> {
    attach_mobile_tun_source(
        manager,
        super::super::mobile_tun_source::MobileTunSource::Borrowed(fd),
        instance_ids,
    )
    .await
}

#[cfg(mobile)]
pub async fn attach_mobile_tun_source(
    manager: &NativeInstanceManager,
    fd: super::super::mobile_tun_source::MobileTunSource,
    instance_ids: Option<&[uuid::Uuid]>,
) -> anyhow::Result<MobileTunConfig> {
    attach_mobile_tun_source_with_ipv4_policy(manager, fd, instance_ids, None).await
}

#[cfg(mobile)]
pub async fn attach_mobile_tun_source_with_ipv4_policy(
    manager: &NativeInstanceManager,
    fd: super::super::mobile_tun_source::MobileTunSource,
    instance_ids: Option<&[uuid::Uuid]>,
    android_route_all_ipv4: Option<bool>,
) -> anyhow::Result<MobileTunConfig> {
    use super::super::mobile_tun_source::MobileTunSource;
    let all_ids = manager
        .instances()
        .into_iter()
        .filter(|instance| {
            instance.state() == CoreInstanceState::Running
                && instance
                    .runtime_host::<NativeInstanceRuntimeHost>()
                    .is_some_and(NativeInstanceRuntimeHost::tun_enabled)
        })
        .map(|instance| instance.instance_id())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if fd.is_detach() {
        let mut errors = Vec::new();
        for id in all_ids {
            if let Err(error) = attach_member(manager, id, fd.clone(), false, None).await {
                errors.push(error.to_string());
            }
        }
        anyhow::ensure!(
            errors.is_empty(),
            "failed to detach mobile TUN fd: {}",
            errors.join("; ")
        );
        return Ok(MobileTunConfig::default());
    }
    let (members, mut rejected) = collect_members(
        manager,
        instance_ids.unwrap_or(&all_ids),
        android_route_all_ipv4,
    )
    .await;
    let mut attached = Vec::new();
    // Open once; a rejected member never replaces or tears down this shared fd.
    for member in members {
        match attach_member(
            manager,
            member.instance_id,
            fd.clone(),
            attached.is_empty(),
            Some(super::super::runtime_host::MobileTunClaims {
                ifconfig: member.claims.clone(),
                pin_ipv4_default: android_route_all_ipv4.is_some(),
            }),
        )
        .await
        {
            Ok(()) => attached.push(member),
            Err(error) if is_claim_conflict(&error) => {
                attach_member(
                    manager,
                    member.instance_id,
                    MobileTunSource::Borrowed(0),
                    false,
                    None,
                )
                .await?;
                rejected.push(MobileTunMemberError {
                    instance_id: member.instance_id,
                    error: error.to_string(),
                });
            }
            Err(error) => {
                for id in &all_ids {
                    let _ = attach_member(manager, *id, MobileTunSource::Borrowed(0), false, None)
                        .await;
                }
                return Err(error.context("failed to attach mobile TUN fd"));
            }
        }
    }
    Ok(config_for_members(&attached, rejected))
}

#[cfg(mobile)]
async fn attach_member(
    manager: &NativeInstanceManager,
    instance_id: uuid::Uuid,
    fd: super::super::mobile_tun_source::MobileTunSource,
    replace_tun_fd: bool,
    claims: Option<super::super::runtime_host::MobileTunClaims>,
) -> anyhow::Result<()> {
    let instance = manager
        .instance(instance_id)
        .ok_or_else(|| anyhow::anyhow!("instance {instance_id} is unavailable"))?;
    let runtime = instance
        .runtime_host::<NativeInstanceRuntimeHost>()
        .ok_or_else(|| anyhow::anyhow!("native runtime host is unavailable"))?;
    runtime
        .attach_mobile_tun_fd(fd, replace_tun_fd, claims)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::shared_virtual_nic::SharedIpv6Route;

    fn member(id: u128, address: &str) -> MobileTunMember {
        MobileTunMember {
            instance_id: uuid::Uuid::from_u128(id),
            claims: SharedIfConfigClaims {
                ipv4_addresses: BTreeSet::from([address.parse().unwrap()]),
                ..Default::default()
            },
            current_claims: None,
            dns: false,
            ipv4_exit: false,
        }
    }

    #[test]
    fn android_mode_controls_the_default_without_losing_overlay_routes_or_dns() {
        let default_route = SharedIpv4Route::new(std::net::Ipv4Addr::UNSPECIFIED, 0, None);
        for policy in [None, Some(false), Some(true)] {
            for existing_default in [false, true] {
                let full = policy.unwrap_or(existing_default);
                let mut profile = member(1, "10.1.0.2/24");
                profile.dns = true;
                profile.claims.ipv4_routes.insert(SharedIpv4Route::new(
                    "192.0.2.0".parse().unwrap(),
                    24,
                    None,
                ));
                if existing_default {
                    profile.claims.ipv4_routes.insert(default_route.clone());
                }
                let (accepted, rejected) = select_members(vec![profile], vec![], policy);
                assert!(rejected.is_empty());
                assert_eq!(
                    accepted[0].claims.android_ipv4_default,
                    policy == Some(true)
                );
                assert_eq!(
                    accepted[0].claims.ipv4_routes.contains(&default_route),
                    full
                );
                let config = config_for_members(&accepted, rejected);
                assert_eq!(
                    config.ipv4_default_instance_id,
                    (policy == Some(true)).then_some(uuid::Uuid::from_u128(1))
                );
                assert_eq!(config.routes.iter().any(|r| r == "0.0.0.0/0"), full);
                for cidr in ["10.1.0.0/24", "192.0.2.0/24", "100.100.100.101/32"] {
                    assert!(config.routes.iter().any(|r| r == cidr));
                }
            }
        }
        let (accepted, rejected) =
            select_members(vec![member(1, "10.2.0.2/0")], vec![], Some(false));
        assert_eq!(
            config_for_members(&accepted, rejected).routes,
            ["10.2.0.2/32"]
        );
    }

    #[test]
    fn android_full_routing_selects_one_exit_or_reports_ambiguous_profiles() {
        for configured_exit in [false, true] {
            let mut first = member(1, "10.1.0.2/24");
            first.current_claims = Some(first.claims.clone());
            let mut second = member(2, "10.2.0.2/24");
            second.ipv4_exit = configured_exit;
            let (accepted, rejected) = select_members(vec![first, second], vec![], Some(true));
            if configured_exit {
                assert!(rejected.is_empty(), "{rejected:?}");
                assert_eq!(accepted.len(), 2);
                assert_eq!(accepted[0].instance_id, uuid::Uuid::from_u128(2));
                assert!(accepted[0].claims.android_ipv4_default);
                assert!(!accepted[1].claims.android_ipv4_default);
            } else {
                assert!(accepted.is_empty());
                assert_eq!(rejected.len(), 2);
            }
        }
    }

    #[test]
    fn keeps_attached_member_when_bootstrap_subnets_overlap() {
        let mut existing = member(2, "10.126.126.2/24");
        existing.current_claims = Some(existing.claims.clone());
        let (members, rejected) = select_members(
            vec![member(1, "10.126.126.1/24"), existing],
            Vec::new(),
            None,
        );
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.addresses, vec!["10.126.126.2/24"]);
        assert_eq!(config.routes, vec!["10.126.126.0/24"]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn reconfigured_member_does_not_displace_unchanged_member() {
        let mut changed = member(1, "10.0.2.1/24");
        changed.current_claims = Some(member(1, "10.0.1.1/24").claims);
        let mut unchanged = member(2, "10.0.2.2/24");
        unchanged.current_claims = Some(unchanged.claims.clone());
        unchanged.current_claims.as_mut().unwrap().mtu = Some(1300);
        let (members, rejected) = select_members(vec![changed, unchanged], Vec::new(), None);
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn projects_ipv6_and_shared_dns_and_rejects_overlapping_proxy_routes() {
        let mut first = member(1, "10.0.1.1/24");
        first.dns = true;
        first
            .claims
            .ipv4_addresses
            .insert("10.0.4.1/32".parse().unwrap());
        first
            .claims
            .ipv6_addresses
            .insert("2001:db8::1/128".parse().unwrap());
        first
            .claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("::".parse().unwrap(), 0, Some(5)));
        let mut second = member(2, "10.0.2.1/24");
        second.dns = true;
        let (members, rejected) = select_members(
            vec![first, second, member(3, "100.100.100.101/32")],
            Vec::new(),
            None,
        );
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 2);
        assert!(config.addresses.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.routes.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.addresses.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"::/0".to_owned()));
        assert_eq!(
            config
                .routes
                .iter()
                .filter(|route| *route == "100.100.100.101/32")
                .count(),
            1
        );
        assert_eq!(config.dns.as_deref(), Some("100.100.100.101"));
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(3));
        let mut route_owner = member(2, "10.0.2.1/24");
        route_owner.claims.ipv4_routes.insert(SharedIpv4Route::new(
            "10.0.1.0".parse().unwrap(),
            24,
            None,
        ));
        let (members, rejected) = select_members(
            vec![member(1, "10.0.1.1/24"), route_owner],
            Vec::new(),
            None,
        );
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 1);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(2));
    }

    #[test]
    fn distinguishes_claim_conflicts_from_device_failures_through_context() {
        let mut claims = SharedIfConfig::default();
        claims.apply_member_claims(uuid::Uuid::from_u128(1), member(1, "10.0.1.1/24").claims);
        let conflict = claims
            .ensure_disjoint(uuid::Uuid::from_u128(2), &member(2, "10.0.1.2/24").claims)
            .unwrap_err();
        let error = anyhow::Error::new(crate::common::error::Error::from(conflict))
            .context("attach mobile TUN failed");
        assert!(is_claim_conflict(&error));
        assert!(!is_claim_conflict(&anyhow::Error::new(
            std::io::Error::from_raw_os_error(19)
        )));
    }
}
