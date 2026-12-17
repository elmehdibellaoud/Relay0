use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

pub const PROTOCOL_VERSION: u8 = 1;
pub const CAPABILITY_E2EE_V1: u32 = 1 << 0;
pub const CAPABILITY_TYPING: u32 = 1 << 1;

/// Cryptographically derived 128-bit peer identifier: first 16 bytes of SHA-256(ed25519_pubkey).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerId(pub [u8; 16]);

impl PeerId {
    pub fn from_ed25519_pubkey(pubkey: &[u8; 32]) -> Self {
        let digest = Sha256::digest(pubkey);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Self(id)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != 16 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes);
        Ok(Self(id))
    }

    /// Short human-friendly identifier (first 4 bytes as uppercase hex, e.g. "A3F9B201").
    pub fn short(&self) -> String {
        hex::encode_upper(&self.0[..4])
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.short())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// Queued locally while peer is out of Bluetooth range; will auto-retry.
    Queued,
    /// Transmitted over BLE transport, awaiting recipient ACK.
    Sent,
    /// Recipient verified and signed a DeliveryAck.
    Delivered,
    /// Failed permanently (e.g. invalid key or exceeded limits).
    Failed,
}

impl DeliveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "queued" => Self::Queued,
            "sent" => Self::Sent,
            "delivered" => Self::Delivered,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypingTarget {
    Nearby,
    Direct(PeerId),
}

/// Inner plaintext encrypted inside `WirePacket::DirectMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmPlaintext {
    pub timestamp_ms: i64,
    pub body: String,
    pub reply_to: Option<[u8; 16]>,
}

/// Application-level framed packet serialized with `postcard` and split into BLE chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirePacket {
    /// Periodic or on-connect signed identity announcement.
    Hello {
        protocol_version: u8,
        capabilities: u32,
        identity_pubkey: [u8; 32],
        x25519_pubkey: [u8; 32],
        nickname: String,
        /// Ed25519 signature over domain-separated Hello payload.
        signature: Vec<u8>,
    },

    /// Public message broadcast to the "Nearby" room (signed, unencrypted).
    NearbyMessage {
        msg_id: [u8; 16],
        sender_id: PeerId,
        sender_pubkey: [u8; 32],
        sender_name: String,
        timestamp_ms: i64,
        body: String,
        /// Ed25519 signature over domain-separated NearbyMessage payload.
        signature: Vec<u8>,
    },

    /// End-to-end encrypted 1-on-1 Direct Message (0-RTT double-DH X25519 + ChaCha20-Poly1305).
    DirectMessage {
        msg_id: [u8; 16],
        sender_id: PeerId,
        recipient_id: PeerId,
        sender_x25519_ephemeral: [u8; 32],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },

    /// Signed delivery confirmation for a DirectMessage.
    DeliveryAck {
        msg_id: [u8; 16],
        sender_id: PeerId,
        recipient_id: PeerId,
        signature: Vec<u8>,
    },

    /// Ephemeral typing presence update.
    TypingIndicator {
        sender_id: PeerId,
        target: TypingTarget,
        is_typing: bool,
    },

    /// Reserved for v2 small file/image transfers over BLE without breaking v1 wire compatibility.
    FileChunk {
        transfer_id: [u8; 16],
        sender_id: PeerId,
        recipient_id: Option<PeerId>,
        seq: u32,
        total_chunks: u32,
        data: Vec<u8>,
    },
}

impl WirePacket {
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}
