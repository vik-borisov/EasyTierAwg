#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingRequest {
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub value: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidRequest {}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartVpnRequest {
    pub ipv4_addr: Option<String>,
    pub ipv4_addrs: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub dns: Option<String>,
    pub exclude_own_application: Option<bool>,
    pub disallowed_applications: Option<Vec<String>>,
    pub allowed_applications: Option<Vec<String>>,
    pub interface_id: Option<String>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub error_msg: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub running: bool,
    #[serde(default)]
    pub attached: bool,
    pub interface_id: Option<String>,
    pub ipv4_addr: Option<String>,
    pub ipv4_addrs: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub dns: Option<String>,
    pub app_policy: Option<VpnAppPolicy>,
    pub error_msg: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnAppPolicy {
    pub kind: String,
    pub packages: Vec<String>,
    pub uids: Vec<u32>,
    pub unavailable_packages: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTileActionResponse {
    pub action: Option<String>,
}
