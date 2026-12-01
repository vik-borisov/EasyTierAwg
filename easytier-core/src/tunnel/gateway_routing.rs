//! Optional confidential route selection on a shared peer listener. The hint
//! selects an instance. Its original XX handshake still authenticates admission.

use std::pin::Pin;

use futures::{SinkExt, StreamExt};

use crate::{
    foundation::time::{Duration, timeout},
    packet::{PacketType, ZCPacket},
};

use super::{TunnelError, ZCPacketSink, ZCPacketStream};

const ROUTE_TIMEOUT: Duration = Duration::from_secs(3);
const ROUTE_PLAINTEXT_LEN: usize = 1024;
const ROUTE_CIPHERTEXT_LEN: usize = ROUTE_PLAINTEXT_LEN + 16;
const ROUTE_PROLOGUE: &[u8] = b"easytier-gateway-route-v1";

#[derive(PartialEq, Eq)]
pub enum GatewayRouteHint {
    NetworkName(String),
    PinnedServerKey([u8; 32]),
}

fn protocol_error() -> TunnelError {
    TunnelError::InvalidPacket("invalid Gateway routing exchange".into())
}

fn noise_builder() -> Result<snow::Builder<'static>, TunnelError> {
    let params = "Noise_NN_25519_ChaChaPoly_SHA256"
        .parse()
        .map_err(|_| protocol_error())?;
    snow::Builder::new(params)
        .prologue(ROUTE_PROLOGUE)
        .map_err(|_| protocol_error())
}

fn packet(payload: &[u8]) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(payload);
    packet.fill_peer_manager_hdr(0, 0, PacketType::GatewayRouting as u8);
    packet
}

fn routing_payload(packet: &ZCPacket, expected_len: usize) -> Result<&[u8], TunnelError> {
    if packet
        .peer_manager_header()
        .is_none_or(|header| header.packet_type != PacketType::GatewayRouting as u8)
        || packet.payload().len() != expected_len
    {
        return Err(protocol_error());
    }
    Ok(packet.payload())
}

/// Respond once to an on-demand Gateway challenge. Pinned clients disclose
/// only the expected server key before their original XX verifies that key.
pub fn respond_to_gateway_request(
    challenge: &ZCPacket,
    network_name: &str,
    pinned_remote_pubkey: Option<&[u8]>,
) -> Result<[ZCPacket; 2], TunnelError> {
    let mut responder = noise_builder()?
        .build_responder()
        .map_err(|_| protocol_error())?;
    let mut plain = [0; ROUTE_PLAINTEXT_LEN];
    if responder
        .read_message(routing_payload(challenge, 32)?, &mut plain)
        .map_err(|_| protocol_error())?
        != 0
    {
        return Err(protocol_error());
    }
    let mut response = [0; 48];
    let response_len = responder
        .write_message(&[], &mut response)
        .map_err(|_| protocol_error())?;
    if response_len != response.len() {
        return Err(protocol_error());
    }
    let value = match pinned_remote_pubkey {
        Some(key) if key.len() == 32 => {
            plain[0] = 1;
            key
        }
        Some(_) => return Err(protocol_error()),
        None => {
            plain[0] = 0;
            network_name.as_bytes()
        }
    };
    if value.is_empty() || value.len() > ROUTE_PLAINTEXT_LEN - 3 {
        return Err(protocol_error());
    }
    plain[1..3].copy_from_slice(&(value.len() as u16).to_be_bytes());
    plain[3..3 + value.len()].copy_from_slice(value);
    let mut transport = responder
        .into_transport_mode()
        .map_err(|_| protocol_error())?;
    let mut encrypted = [0; ROUTE_CIPHERTEXT_LEN];
    let length = transport
        .write_message(&plain, &mut encrypted)
        .map_err(|_| protocol_error())?;
    if length != encrypted.len() {
        return Err(protocol_error());
    }
    Ok([packet(&response), packet(&encrypted)])
}

/// Request one routing hint, with a fixed memory bound and total deadline.
/// The returned hint carries no admission or authentication authority.
pub async fn request_gateway_route(
    stream: &mut Pin<Box<dyn ZCPacketStream>>,
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
) -> Result<GatewayRouteHint, TunnelError> {
    timeout(ROUTE_TIMEOUT, async {
        let mut initiator = noise_builder()?
            .build_initiator()
            .map_err(|_| protocol_error())?;
        // Snow reserves capacity for an authentication tag even on NN's
        // unencrypted first flight. Only the returned 32 bytes go on wire.
        let mut challenge = [0; 64];
        let length = initiator
            .write_message(&[], &mut challenge)
            .map_err(|_| protocol_error())?;
        if length != 32 {
            return Err(protocol_error());
        }
        sink.send(packet(&challenge[..length])).await?;
        let response = stream.next().await.ok_or(TunnelError::Shutdown)??;
        let mut plain = [0; ROUTE_PLAINTEXT_LEN];
        if initiator
            .read_message(routing_payload(&response, 48)?, &mut plain)
            .map_err(|_| protocol_error())?
            != 0
        {
            return Err(protocol_error());
        }
        let encrypted = stream.next().await.ok_or(TunnelError::Shutdown)??;
        let mut transport = initiator
            .into_transport_mode()
            .map_err(|_| protocol_error())?;
        let length = transport
            .read_message(
                routing_payload(&encrypted, ROUTE_CIPHERTEXT_LEN)?,
                &mut plain,
            )
            .map_err(|_| protocol_error())?;
        if length != plain.len() {
            return Err(protocol_error());
        }
        let value_len = u16::from_be_bytes([plain[1], plain[2]]) as usize;
        if value_len == 0 || value_len > plain.len() - 3 {
            return Err(protocol_error());
        }
        let value = &plain[3..3 + value_len];
        match plain[0] {
            0 => Ok(GatewayRouteHint::NetworkName(
                std::str::from_utf8(value)
                    .map_err(|_| protocol_error())?
                    .to_owned(),
            )),
            1 => Ok(GatewayRouteHint::PinnedServerKey(
                value.try_into().map_err(|_| protocol_error())?,
            )),
            _ => Err(protocol_error()),
        }
    })
    .await
    .map_err(|_| TunnelError::Shutdown)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn encrypted_route_is_padded_and_pinned_selector_omits_client_name() {
        for pinned in [false, true] {
            let (server, client) = crate::tunnel::ring::create_ring_tunnel_pair();
            let server_task = tokio::spawn(async move {
                let (mut stream, mut sink) = server.split();
                request_gateway_route(&mut stream, &mut sink).await
            });
            let (mut stream, mut sink) = client.split();
            let challenge = stream.next().await.unwrap().unwrap();
            let name = "private-gateway-test-network";
            let key = [7; 32];
            let messages =
                respond_to_gateway_request(&challenge, name, pinned.then_some(key.as_slice()))
                    .unwrap();
            assert_eq!(messages[0].payload().len(), 48);
            assert_eq!(messages[1].payload().len(), ROUTE_CIPHERTEXT_LEN);
            for message in messages {
                assert!(
                    !message
                        .payload()
                        .windows(name.len())
                        .any(|part| part == name.as_bytes())
                );
                sink.send(message).await.unwrap();
            }
            let hint = server_task.await.unwrap().unwrap();
            if pinned {
                assert!(matches!(hint, GatewayRouteHint::PinnedServerKey(value) if value == key));
            } else {
                assert!(matches!(hint, GatewayRouteHint::NetworkName(value) if value == name));
            }
        }
    }

    #[tokio::test]
    async fn rejects_tampered_route_ciphertext() {
        let (server, client) = crate::tunnel::ring::create_ring_tunnel_pair();
        let task = tokio::spawn(async move {
            let (mut stream, mut sink) = server.split();
            request_gateway_route(&mut stream, &mut sink).await
        });
        let (mut stream, mut sink) = client.split();
        let challenge = stream.next().await.unwrap().unwrap();
        let [response, encrypted] = respond_to_gateway_request(&challenge, "mesh-a", None).unwrap();
        sink.send(response).await.unwrap();
        let mut bytes = encrypted.payload().to_vec();
        bytes[0] ^= 1;
        sink.send(packet(&bytes)).await.unwrap();
        assert!(task.await.unwrap().is_err());
    }

    #[test]
    fn rejects_invalid_challenge_and_oversized_names() {
        assert!(respond_to_gateway_request(&packet(&[0; 31]), "mesh", None).is_err());
        let mut initiator = noise_builder().unwrap().build_initiator().unwrap();
        let mut challenge = [0; 64];
        let length = initiator.write_message(&[], &mut challenge).unwrap();
        assert!(
            respond_to_gateway_request(
                &packet(&challenge[..length]),
                &"x".repeat(ROUTE_PLAINTEXT_LEN),
                None
            )
            .is_err()
        );
        assert!(
            respond_to_gateway_request(&packet(&challenge[..length]), "mesh", Some(&[1; 31]))
                .is_err()
        );
    }

    #[tokio::test]
    async fn idle_routing_exchange_expires_within_its_deadline() {
        let (server, client) = crate::tunnel::ring::create_ring_tunnel_pair();
        let task = tokio::spawn(async move {
            let (mut stream, mut sink) = server.split();
            request_gateway_route(&mut stream, &mut sink).await
        });
        let (mut stream, _sink) = client.split();
        assert!(stream.next().await.unwrap().is_ok());
        let result = tokio::time::timeout(ROUTE_TIMEOUT + Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(TunnelError::Shutdown)));
    }
}
