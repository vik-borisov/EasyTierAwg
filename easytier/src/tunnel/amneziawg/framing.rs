use std::{
    borrow::Cow,
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};

use bytes::{BufMut, Bytes, BytesMut};
use easytier_core::packet::{
    PEER_MANAGER_HEADER_SIZE, WG_TUNNEL_HEADER_SIZE, ZCPacket, ZCPacketType,
};

use super::MAX_INNER_IP;

// Unfragmented records retain the original prototype's synthetic IPv4 header.
// Extended IHL makes older clients discard fragments without reading them as
// peer-manager frames. Protocol 253 is reserved for experimentation.
const FRAGMENT_PROTOCOL: u8 = 253;
const FRAGMENT_IHL: u8 = 0x46;
const FRAGMENT_IP_HEADER: usize = WG_TUNNEL_HEADER_SIZE + 4;
const FRAGMENT_HEADER: usize = 10;
const MAX_FRAME: usize = 8192;
const MAX_FRAGMENTS: usize = u32::BITS as usize;
const MAX_INCOMPLETE_FRAMES: usize = 8;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct FrameCodec {
    next_id: u32,
    incomplete: HashMap<u32, PendingFrame>,
}

impl Default for FrameCodec {
    fn default() -> Self {
        Self {
            next_id: rand::random(),
            incomplete: HashMap::new(),
        }
    }
}

struct PendingFrame {
    payload: BytesMut,
    stride: usize,
    received: u32,
    created_at: Instant,
}

impl FrameCodec {
    pub(super) fn prepare(frame: ZCPacket) -> Option<Bytes> {
        let mut frame = frame.convert_type(ZCPacketType::WG);
        let len = frame.buf_len();
        if !(WG_TUNNEL_HEADER_SIZE + PEER_MANAGER_HEADER_SIZE..=MAX_FRAME).contains(&len) {
            return None;
        }
        let header = &mut frame.mut_wg_tunnel_header()?.ipv4_header;
        *header = ip_header(len, 0);
        Some(frame.into_bytes())
    }

    pub(super) fn encode<'a>(
        &mut self,
        frame: &'a Bytes,
        max_inner: usize,
    ) -> Option<Cow<'a, [Bytes]>> {
        let max_inner = max_inner.min(MAX_INNER_IP);
        let len = frame.len();
        if len <= max_inner {
            return Some(Cow::Borrowed(std::slice::from_ref(frame)));
        }

        let payload = &frame[WG_TUNNEL_HEADER_SIZE..];
        let headers = FRAGMENT_IP_HEADER + FRAGMENT_HEADER;
        let stride = max_inner.checked_sub(headers).filter(|size| *size > 0)?;
        let count = payload.len().div_ceil(stride);
        if count > MAX_FRAGMENTS {
            return None;
        }
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        let mut fragments = Vec::with_capacity(count);
        for (index, chunk) in payload.chunks(stride).enumerate() {
            let mut packet = BytesMut::with_capacity(headers + chunk.len());
            let mut header = ip_header(headers + chunk.len(), FRAGMENT_PROTOCOL);
            header[0] = FRAGMENT_IHL;
            packet.extend_from_slice(&header);
            packet.put_u32(0);
            packet.put_u32(id);
            packet.put_u16(payload.len() as u16);
            packet.put_u16(stride as u16);
            packet.put_u16(index as u16);
            packet.extend_from_slice(chunk);
            fragments.push(packet.freeze());
        }
        Some(Cow::Owned(fragments))
    }

    pub(super) fn decode(&mut self, packet: &[u8]) -> Option<ZCPacket> {
        if !(WG_TUNNEL_HEADER_SIZE..=MAX_INNER_IP).contains(&packet.len())
            || u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len()
        {
            return None;
        }
        let payload = &packet[WG_TUNNEL_HEADER_SIZE..];
        match (packet[0], packet[9]) {
            (0x45, 0) if payload.len() >= PEER_MANAGER_HEADER_SIZE => Some(ZCPacket::new_from_buf(
                BytesMut::from(packet),
                ZCPacketType::WG,
            )),
            (FRAGMENT_IHL, FRAGMENT_PROTOCOL) => {
                self.decode_fragment(packet.get(FRAGMENT_IP_HEADER..)?)
            }
            _ => None,
        }
    }

    fn decode_fragment(&mut self, fragment: &[u8]) -> Option<ZCPacket> {
        let (header, data) = fragment.split_at_checked(FRAGMENT_HEADER)?;
        let id = u32::from_be_bytes(header[..4].try_into().ok()?);
        let len = u16::from_be_bytes(header[4..6].try_into().ok()?) as usize;
        let stride = u16::from_be_bytes(header[6..8].try_into().ok()?) as usize;
        let index = u16::from_be_bytes(header[8..10].try_into().ok()?) as usize;
        if !(PEER_MANAGER_HEADER_SIZE..=MAX_FRAME - WG_TUNNEL_HEADER_SIZE).contains(&len)
            || !(1..=MAX_INNER_IP - FRAGMENT_IP_HEADER - FRAGMENT_HEADER).contains(&stride)
        {
            return None;
        }
        let count = len.div_ceil(stride);
        if count > MAX_FRAGMENTS || index >= count {
            return None;
        }
        let start = index * stride;
        if data.len() != stride.min(len - start) {
            return None;
        }

        let now = Instant::now();
        self.incomplete
            .retain(|_, frame| now.duration_since(frame.created_at) < REASSEMBLY_TIMEOUT);
        if self.incomplete.len() == MAX_INCOMPLETE_FRAMES && !self.incomplete.contains_key(&id) {
            let oldest_id = *self
                .incomplete
                .iter()
                .min_by_key(|(_, frame)| frame.created_at)?
                .0;
            self.incomplete.remove(&oldest_id);
        }
        let frame = match self.incomplete.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(PendingFrame {
                payload: BytesMut::zeroed(len),
                stride,
                received: 0,
                created_at: now,
            }),
        };
        let bit = 1 << index;
        if frame.payload.len() != len || frame.stride != stride || frame.received & bit != 0 {
            return None;
        }
        frame.payload[start..start + data.len()].copy_from_slice(data);
        frame.received |= bit;
        if frame.received.count_ones() as usize != count {
            return None;
        }
        let frame = self.incomplete.remove(&id)?;
        let packet_len = WG_TUNNEL_HEADER_SIZE + len;
        let mut packet = BytesMut::with_capacity(packet_len);
        packet.extend_from_slice(&ip_header(packet_len, 0));
        packet.extend_from_slice(&frame.payload);
        Some(ZCPacket::new_from_buf(packet, ZCPacketType::WG))
    }
}

fn ip_header(len: usize, protocol: u8) -> [u8; WG_TUNNEL_HEADER_SIZE] {
    let mut header = [0; WG_TUNNEL_HEADER_SIZE];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header
}
