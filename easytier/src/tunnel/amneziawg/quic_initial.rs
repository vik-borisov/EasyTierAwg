//! Adapt the single curl Initial emitted by the pinned WireSock generator.
//! This operates only on local engine output. The original packet is never sent.

use anyhow::{Context, Result, ensure};
use rustls::{
    Side,
    crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{DirectionalKeys, Version},
};

// WireSock's default browser is curl: QUIC v1, 8-byte DCID, empty SCID and
// token, two-byte Length, one-byte packet number (0), one CRYPTO frame.
pub(super) const WIRESOCK_SIZE: usize = 1250;
pub(super) const WIRE_SIZE: usize = 1200;
const DCID: std::ops::Range<usize> = 6..14;
const LENGTH: std::ops::Range<usize> = 16..18;
const PN: usize = 18;
const HEADER_LEN: usize = PN + 1;

fn client_keys(dcid: &[u8]) -> DirectionalKeys {
    TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("ring AES-128-GCM supports QUIC Initial protection")
        .keys(dcid, Side::Client, Version::V1)
        .local
}

fn open(packet: &mut [u8]) -> Result<&[u8]> {
    ensure!(
        packet.len() >= WIRE_SIZE
            && packet[0] & 0xf0 == 0xc0
            && packet[1..6] == [0, 0, 0, 1, 8]
            && packet[14..16] == [0, 0]
            && packet[LENGTH] == encoded_length(packet.len()),
        "unexpected WireSock curl Initial header"
    );
    let keys = client_keys(&packet[DCID]);
    let (header, payload) = packet.split_at_mut(HEADER_LEN);
    // RFC 9001 §5.4.2 samples at PN offset + 4 (three bytes into payload).
    let (prefix, pn) = header.split_at_mut(PN);
    keys.header.decrypt_in_place(
        &payload[3..3 + keys.header.sample_len()],
        &mut prefix[0],
        pn,
    )?;
    ensure!(
        prefix[0] == 0xc0 && pn == [0],
        "unexpected QUIC packet number"
    );
    Ok(keys.packet.decrypt_in_place(0, header, payload)?)
}

fn encoded_length(packet_size: usize) -> [u8; 2] {
    (0x4000 | (packet_size - PN) as u16).to_be_bytes()
}

/// Keep the entire CRYPTO frame and replace only trailing PADDING. Use a new
/// DCID so the adapted packet has fresh Initial keys, then protect its header.
pub(super) fn fit(packet: &mut [u8]) -> Result<&[u8]> {
    ensure!(
        packet.len() == WIRESOCK_SIZE,
        "unexpected WireSock curl Initial size"
    );
    let plaintext = open(packet).context("open WireSock QUIC Initial")?;
    // The generator emits CRYPTO (0x06), offset zero and a two-byte length.
    ensure!(
        plaintext.len() >= 4 && plaintext[..2] == [6, 0] && plaintext[2] >> 6 == 1,
        "unexpected WireSock QUIC CRYPTO frame"
    );
    let crypto_len = usize::from(u16::from_be_bytes([plaintext[2] & 0x3f, plaintext[3]]));
    let kept = plaintext.len() - (WIRESOCK_SIZE - WIRE_SIZE);
    ensure!(
        4 + crypto_len <= kept && plaintext[4 + crypto_len..].iter().all(|&b| b == 0),
        "WireSock QUIC Initial does not fit using PADDING alone"
    );

    let packet = &mut packet[..WIRE_SIZE];
    seal(packet)?;
    Ok(packet)
}

fn seal(packet: &mut [u8]) -> Result<()> {
    let length = encoded_length(packet.len());
    packet[DCID].copy_from_slice(&rand::random::<[u8; 8]>());
    packet[LENGTH].copy_from_slice(&length);
    let keys = client_keys(&packet[DCID]);
    let (header, payload) = packet.split_at_mut(HEADER_LEN);
    let (body, tag) = payload.split_at_mut(payload.len() - keys.packet.tag_len());
    tag.copy_from_slice(keys.packet.encrypt_in_place(0, header, body)?.as_ref());
    let (prefix, pn) = header.split_at_mut(PN);
    keys.header.encrypt_in_place(
        &payload[3..3 + keys.header.sample_len()],
        &mut prefix[0],
        pn,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::amneziawg::{AwgConfig, Session, TunnResult};
    use easytier_core::config::toml::AwgProtocolImitation;

    fn wiresock_initial() -> Vec<u8> {
        let profile = AwgConfig::for_network_with_imitation(
            "awg-initial-test",
            Some("test-secret"),
            AwgProtocolImitation::Quic,
        )
        .unwrap();
        assert!(profile.ingress_profile().2.is_some());
        let mut session = Session::new(&profile, None).unwrap();
        let mut buffer = [0; 1500];
        let TunnResult::WriteToNetwork(packet) = session
            .engine
            .format_handshake_initiation(&mut buffer, false)
        else {
            panic!("expected a WireSock Initial")
        };
        assert_eq!(packet.len(), WIRESOCK_SIZE);
        packet.to_vec()
    }

    #[test]
    fn resized_initial_authenticates_and_keeps_wiresock_client_hello() {
        let mut packet = wiresock_initial();
        let mut original = packet.clone();
        let before = open(&mut original).unwrap();
        let mut resized = fit(&mut packet).unwrap().to_vec();
        assert_eq!(resized.len(), WIRE_SIZE);
        let after = open(&mut resized).expect("resized Initial must authenticate");
        assert_eq!(after, &before[..after.len()]);
        assert!(before[after.len()..].iter().all(|&b| b == 0));
        assert_eq!(&after[..2], &[6, 0]); // CRYPTO at offset zero
        assert_eq!(after[4], 1); // TLS ClientHello
        let crypto_len = usize::from(u16::from_be_bytes([after[2] & 0x3f, after[3]]));
        assert_eq!(&before[4..4 + crypto_len], &after[4..4 + crypto_len]);
    }

    #[test]
    fn refuses_damaged_initial_or_crypto_that_cannot_fit() {
        let mut packet = wiresock_initial();
        let mut damaged = packet.clone();
        damaged[100] ^= 1;
        assert!(fit(&mut damaged).is_err());

        let frame_len = (open(&mut packet).unwrap().len() - 4) as u16;
        packet[HEADER_LEN + 2..HEADER_LEN + 4].copy_from_slice(&(frame_len | 0x4000).to_be_bytes());
        seal(&mut packet).unwrap();
        let error = fit(&mut packet).unwrap_err();
        assert!(error.to_string().contains("PADDING"));
    }
}
