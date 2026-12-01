use std::path::Path;

use anyhow::{Context, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun_amneziawg::{
    noise::{
        amnezia::{AmneziaConfig, AmneziaImitationProtocol},
        handshake::ObfuscationRanges,
    },
    x25519::{PublicKey, StaticSecret},
};
use easytier_core::config::toml::AwgProtocolImitation;
use serde::Deserialize;

use super::MAX_INNER_IP;

const MAX_PREFIX: u16 = 64;
const MAX_JUNK_COUNT: u16 = 8;
const MAX_JUNK_SIZE: u16 = 1200;
const MAX_CONTENT_PADDING: u32 = 32;

#[derive(Clone)]
pub(crate) struct AwgConfig {
    // Built-in network profiles can select another advertised mode using the same keys.
    network_base_profile: Option<AmneziaConfig>,
    pub(super) private_key: StaticSecret,
    pub(super) peer_public_key: PublicKey,
    pub(super) obfuscation: ObfuscationRanges,
    pub(super) profile: AmneziaConfig,
    responder_keys: Option<(StaticSecret, PublicKey)>,
    prefixes: [u16; 4],
    random_trailers: bool,
    header_key: Option<[u8; 32]>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ProfileFile {
    private_key: String,
    peer_public_key: String,
    h1: [u32; 2],
    h2: [u32; 2],
    h3: [u32; 2],
    h4: [u32; 2],
    s1: u16,
    s2: u16,
    s3: u16,
    s4: u16,
    jc: u16,
    jmin: u16,
    jmax: u16,
    header_protection_key: Option<String>,
    content_padding_addition: [u32; 2],
    random_trailers: bool,
    disable_cookies: bool,
    protocol_imitation: AwgProtocolImitation,
}

impl AwgConfig {
    pub(super) fn for_endpoint(
        self: &std::sync::Arc<Self>,
        url: &url::Url,
    ) -> anyhow::Result<std::sync::Arc<Self>> {
        let mode = match url.query() {
            None => return Ok(self.clone()),
            Some("profile=plain") => AwgProtocolImitation::None,
            Some("profile=quic") => AwgProtocolImitation::Quic,
            Some(_) => anyhow::bail!("unsupported AWG endpoint profile"),
        };
        let base = self
            .network_base_profile
            .as_ref()
            .context("an endpoint cannot override a custom AWG file profile")?;
        let mut selected = (**self).clone();
        selected.profile = base.clone();
        Ok(std::sync::Arc::new(selected.with_protocol_imitation(mode)?))
    }

    fn with_protocol_imitation(mut self, mode: AwgProtocolImitation) -> anyhow::Result<Self> {
        if mode == AwgProtocolImitation::Quic {
            ensure!(
                self.prefixes.iter().all(|&size| size > 0),
                "QUIC imitation needs at least one byte in each AmneziaWG S1-S4 prefix"
            );
            // This fixed profile uses one curl-style Initial as its entire preamble.
            // WireSock's additional QUIC Jc packets can exceed the IPv6 UDP budget.
            self.profile = self
                .profile
                .with_pre_handshake_junk(0, 0, 0, 0)
                .with_protocol_imitation(AmneziaImitationProtocol::Quic, None);
        }
        self.profile.validate().map_err(anyhow::Error::msg)?;
        Ok(self)
    }

    #[cfg(test)]
    pub(super) fn for_network(name: &str, secret: Option<&str>) -> anyhow::Result<Self> {
        Self::for_network_with_imitation(name, secret, AwgProtocolImitation::None)
    }

    pub(crate) fn for_network_with_imitation(
        name: &str,
        secret: Option<&str>,
        mode: AwgProtocolImitation,
    ) -> anyhow::Result<Self> {
        // These role keys bootstrap the transport. A credential-only network has
        // no shared secret, so its bootstrap keys are public and never establish
        // a peer's identity. EasyTier still performs its normal credential handshake.
        let kdf = hkdf::Hkdf::<sha2::Sha256>::new(
            Some(b"EasyTier AmneziaWG mesh v1"),
            secret.unwrap_or_default().as_bytes(),
        );
        let mut initiator = [0; 32];
        let mut responder = [0; 32];
        kdf.expand_multi_info(&[b"initiator\0", name.as_bytes()], &mut initiator)
            .map_err(|_| anyhow!("could not derive AmneziaWG initiator key"))?;
        kdf.expand_multi_info(&[b"responder\0", name.as_bytes()], &mut responder)
            .map_err(|_| anyhow!("could not derive AmneziaWG responder key"))?;
        let initiator = StaticSecret::from(initiator);
        let responder = StaticSecret::from(responder);
        let responder_public = PublicKey::from(&responder);
        let initiator_public = PublicKey::from(&initiator);
        let prefixes = [20, 24, 16, 32];
        let mut header_key = [0; 32];
        kdf.expand_multi_info(&[b"header-protection\0", name.as_bytes()], &mut header_key)
            .map_err(|_| anyhow!("could not derive AmneziaWG header protection key"))?;
        let profile = AmneziaConfig::new(prefixes[0], prefixes[1], prefixes[2], prefixes[3])
            .with_header_protection(header_key)
            .with_pre_handshake_junk(2, 73, 90, 0)
            .with_random_trailers(true);
        let obfuscation = ObfuscationRanges::new(100, 115, 200, 215, 300, 315, 400, 415)
            .map_err(anyhow::Error::msg)?;
        Self {
            network_base_profile: Some(profile.clone()),
            private_key: initiator,
            peer_public_key: responder_public,
            obfuscation,
            profile,
            responder_keys: Some((responder, initiator_public)),
            prefixes,
            random_trailers: true,
            header_key: Some(header_key),
        }
        .with_protocol_imitation(mode)
    }

    pub(super) fn keys(&self, responder: bool) -> (&StaticSecret, PublicKey) {
        if responder && let Some((secret, peer)) = &self.responder_keys {
            return (secret, *peer);
        }
        (&self.private_key, self.peer_public_key)
    }

    pub(super) fn ingress_profile(&self) -> ([u16; 4], bool, Option<&[u8; 32]>) {
        (
            self.prefixes,
            self.random_trailers,
            self.header_key.as_ref(),
        )
    }

    #[cfg(test)]
    pub(super) fn test_peer(
        private_key: StaticSecret,
        peer_public_key: PublicKey,
        obfuscation: ObfuscationRanges,
        profile: AmneziaConfig,
        prefixes: [u16; 4],
        random_trailers: bool,
        header_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            private_key,
            peer_public_key,
            obfuscation,
            profile,
            responder_keys: None,
            network_base_profile: None,
            prefixes,
            random_trailers,
            header_key,
        }
    }

    pub(crate) fn load(path: &Path) -> anyhow::Result<Self> {
        let input = std::fs::read_to_string(path).context("failed to read AmneziaWG profile")?;
        // TOML's formatted parse error may contain the line with a private key.
        let file = toml::from_str::<ProfileFile>(&input)
            .map_err(|_| anyhow!("invalid AmneziaWG profile TOML"))?;
        Self::from_file(file)
    }

    fn from_file(file: ProfileFile) -> anyhow::Result<Self> {
        let private_key = StaticSecret::from(decode_key(&file.private_key, "private_key")?);
        let peer_public_key =
            PublicKey::from(decode_key(&file.peer_public_key, "peer_public_key")?);
        ensure!(
            peer_public_key != PublicKey::from(&private_key)
                && private_key
                    .diffie_hellman(&peer_public_key)
                    .was_contributory(),
            "AmneziaWG peer_public_key must identify a different X25519 peer"
        );

        let [s1, s2, s3, s4] = [file.s1, file.s2, file.s3, file.s4];
        ensure!(
            [s1, s2, s3, s4].into_iter().all(|size| size <= MAX_PREFIX),
            "AmneziaWG S1-S4 must not exceed {MAX_PREFIX} bytes"
        );
        ensure!(
            file.jc <= MAX_JUNK_COUNT
                && if file.jc == 0 {
                    file.jmin == 0 && file.jmax == 0
                } else {
                    0 < file.jmin && file.jmin <= file.jmax && file.jmax <= MAX_JUNK_SIZE
                },
            "AmneziaWG Jc must be 0..={MAX_JUNK_COUNT}, with Jmin and Jmax either both zero (Jc=0) or 1 <= Jmin <= Jmax <= {MAX_JUNK_SIZE}"
        );
        let [padding_min, padding_max] = file.content_padding_addition;
        ensure!(
            padding_min <= padding_max && padding_max <= MAX_CONTENT_PADDING,
            "AmneziaWG content_padding_addition requires 0 <= min <= max <= {MAX_CONTENT_PADDING}"
        );

        let [h1_min, h1_max] = file.h1;
        let [h2_min, h2_max] = file.h2;
        let [h3_min, h3_max] = file.h3;
        let [h4_min, h4_max] = file.h4;
        let obfuscation = ObfuscationRanges::new(
            h1_min, h1_max, h2_min, h2_max, h3_min, h3_max, h4_min, h4_max,
        )
        .map_err(anyhow::Error::msg)
        .context("invalid AmneziaWG H1-H4")?;

        let mut profile = AmneziaConfig::new(s1, s2, s3, s4)
            .with_pre_handshake_junk(file.jc, file.jmin, file.jmax, 0)
            .with_content_padding_addition(padding_min, padding_max, MAX_INNER_IP as u16)
            .with_random_trailers(file.random_trailers)
            .with_disable_cookies(file.disable_cookies);
        let header_key = file
            .header_protection_key
            .as_deref()
            .map(|key| decode_key(key, "header_protection_key"))
            .transpose()?;
        if let Some(key) = header_key {
            profile = profile.with_header_protection(key);
        }
        Self {
            private_key,
            peer_public_key,
            obfuscation,
            profile,
            responder_keys: None,
            network_base_profile: None,
            prefixes: [s1, s2, s3, s4],
            random_trailers: file.random_trailers,
            header_key,
        }
        .with_protocol_imitation(file.protocol_imitation)
        .context("invalid AmneziaWG profile parameters")
    }
}

fn decode_key(value: &str, field: &str) -> anyhow::Result<[u8; 32]> {
    let mut decoded = [0; 33];
    let size = STANDARD
        .decode_slice(value, &mut decoded)
        .map_err(|_| anyhow!("AmneziaWG {field} must be a 32-byte base64 key"))?;
    let key: [u8; 32] = decoded[..32].try_into().unwrap();
    ensure!(
        size == key.len() && key != [0; 32],
        "AmneziaWG {field} must be a nonzero 32-byte base64 key"
    );
    Ok(key)
}
