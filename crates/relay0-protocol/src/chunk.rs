use crate::{MAX_PACKET_BYTES, PROTOCOL_VERSION};
use rand::Rng;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const CHUNK_MAGIC: [u8; 2] = *b"R0";
pub const CHUNK_HEADER_LEN: usize = 11;
/// Conservative BLE GATT payload size per write (safe with BLE 4.2+ DLE; works down to 20 bytes if configured).
pub const DEFAULT_BLE_MTU_PAYLOAD: usize = 180;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ChunkError {
    #[error("MTU payload too small ({0} bytes); must exceed header size ({CHUNK_HEADER_LEN})")]
    MtuTooSmall(usize),
    #[error("payload too large ({0} bytes; max {MAX_PACKET_BYTES})")]
    PayloadTooLarge(usize),
    #[error("chunk too short ({0} bytes)")]
    Truncated(usize),
    #[error("invalid chunk magic")]
    BadMagic,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid chunk index {index} of {total}")]
    InvalidIndex { index: u16, total: u16 },
    #[error("chunk count mismatch for transfer {transfer_id}")]
    ChunkCountMismatch { transfer_id: u32 },
}

/// Wire framing for splitting a serialized `WirePacket` across BLE GATT MTU writes.
///
/// Layout (big-endian):
/// - `[0..2]`: magic `b"R0"`
/// - `[2]`: protocol version (`1`)
/// - `[3..7]`: `transfer_id: u32`
/// - `[7..9]`: `chunk_index: u16`
/// - `[9..11]`: `total_chunks: u16`
/// - `[11..]`: chunk payload bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkFrame {
    pub version: u8,
    pub transfer_id: u32,
    pub chunk_index: u16,
    pub total_chunks: u16,
    pub payload: Vec<u8>,
}

impl ChunkFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&CHUNK_MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ChunkError> {
        if bytes.len() < CHUNK_HEADER_LEN {
            return Err(ChunkError::Truncated(bytes.len()));
        }
        if bytes[0..2] != CHUNK_MAGIC {
            return Err(ChunkError::BadMagic);
        }
        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(ChunkError::UnsupportedVersion(version));
        }
        let transfer_id = u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        let chunk_index = u16::from_be_bytes([bytes[7], bytes[8]]);
        let total_chunks = u16::from_be_bytes([bytes[9], bytes[10]]);
        if total_chunks == 0 || chunk_index >= total_chunks {
            return Err(ChunkError::InvalidIndex {
                index: chunk_index,
                total: total_chunks,
            });
        }
        Ok(Self {
            version,
            transfer_id,
            chunk_index,
            total_chunks,
            payload: bytes[CHUNK_HEADER_LEN..].to_vec(),
        })
    }

    /// Split a serialized packet into MTU-sized BLE chunks.
    pub fn split_payload(payload: &[u8], mtu_payload: usize) -> Result<Vec<Self>, ChunkError> {
        if mtu_payload <= CHUNK_HEADER_LEN {
            return Err(ChunkError::MtuTooSmall(mtu_payload));
        }
        if payload.len() > MAX_PACKET_BYTES {
            return Err(ChunkError::PayloadTooLarge(payload.len()));
        }
        let max_data = mtu_payload - CHUNK_HEADER_LEN;
        let transfer_id: u32 = rand::thread_rng().gen();

        if payload.is_empty() {
            return Ok(vec![Self {
                version: PROTOCOL_VERSION,
                transfer_id,
                chunk_index: 0,
                total_chunks: 1,
                payload: Vec::new(),
            }]);
        }

        let chunks: Vec<&[u8]> = payload.chunks(max_data).collect();
        let total_chunks = u16::try_from(chunks.len())
            .map_err(|_| ChunkError::PayloadTooLarge(payload.len()))?;

        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(i, slice)| Self {
                version: PROTOCOL_VERSION,
                transfer_id,
                chunk_index: i as u16,
                total_chunks,
                payload: slice.to_vec(),
            })
            .collect())
    }
}

struct PendingTransfer {
    total_chunks: u16,
    received: usize,
    total_bytes: usize,
    parts: Vec<Option<Vec<u8>>>,
    created_at: Instant,
}

/// Reassembles incoming BLE `ChunkFrame`s keyed by `(source_tag, transfer_id)`.
#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<(String, u32), PendingTransfer>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evict_expired(&mut self) {
        let now = Instant::now();
        self.pending
            .retain(|_, v| now.duration_since(v.created_at) < REASSEMBLY_TIMEOUT);
    }

    /// Ingest a raw BLE chunk frame. Returns `Ok(Some(full_bytes))` once all chunks arrive.
    pub fn push_raw(
        &mut self,
        source_tag: &str,
        raw: &[u8],
    ) -> Result<Option<Vec<u8>>, ChunkError> {
        let frame = ChunkFrame::decode(raw)?;
        self.push_frame(source_tag, frame)
    }

    pub fn push_frame(
        &mut self,
        source_tag: &str,
        frame: ChunkFrame,
    ) -> Result<Option<Vec<u8>>, ChunkError> {
        self.evict_expired();

        if frame.total_chunks == 1 {
            if frame.payload.len() > MAX_PACKET_BYTES {
                return Err(ChunkError::PayloadTooLarge(frame.payload.len()));
            }
            return Ok(Some(frame.payload));
        }

        let key = (source_tag.to_string(), frame.transfer_id);
        let entry = self.pending.entry(key.clone()).or_insert_with(|| PendingTransfer {
            total_chunks: frame.total_chunks,
            received: 0,
            total_bytes: 0,
            parts: vec![None; frame.total_chunks as usize],
            created_at: Instant::now(),
        });

        if entry.total_chunks != frame.total_chunks {
            self.pending.remove(&key);
            return Err(ChunkError::ChunkCountMismatch {
                transfer_id: frame.transfer_id,
            });
        }

        let idx = frame.chunk_index as usize;
        if entry.parts[idx].is_none() {
            entry.total_bytes += frame.payload.len();
            if entry.total_bytes > MAX_PACKET_BYTES {
                self.pending.remove(&key);
                return Err(ChunkError::PayloadTooLarge(MAX_PACKET_BYTES + 1));
            }
            entry.parts[idx] = Some(frame.payload);
            entry.received += 1;
        }

        if entry.received == entry.total_chunks as usize {
            let completed = self.pending.remove(&key).expect("entry exists");
            let mut full = Vec::with_capacity(completed.total_bytes);
            for part in completed.parts {
                if let Some(bytes) = part {
                    full.extend_from_slice(&bytes);
                }
            }
            Ok(Some(full))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{PeerId, TypingTarget, WirePacket};

    #[test]
    fn split_and_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        let frames = ChunkFrame::split_payload(&payload, 64).unwrap();
        assert!(frames.len() > 10);

        let mut reassembler = Reassembler::new();
        let mut reversed = frames.clone();
        reversed.reverse();

        let mut assembled = None;
        for f in reversed {
            let encoded = f.encode();
            if let Some(done) = reassembler.push_raw("peer-a", &encoded).unwrap() {
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.unwrap(), payload);
    }

    #[test]
    fn wire_packet_roundtrip() {
        let peer = PeerId::from_ed25519_pubkey(&[7u8; 32]);
        let pkt = WirePacket::TypingIndicator {
            sender_id: peer,
            target: TypingTarget::Nearby,
            is_typing: true,
        };
        let bytes = pkt.to_bytes().unwrap();
        let decoded = WirePacket::from_bytes(&bytes).unwrap();
        assert_eq!(pkt, decoded);
    }
}
