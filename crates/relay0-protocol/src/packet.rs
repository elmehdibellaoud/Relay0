use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

pub const PROTOCOL_VERSION: u8 = 1;
pub const CAPABILITY_E2EE_V1: u32 = 1 << 0;
pub const CAPABILITY_TYPING: u32 = 1 << 1;
pub const CAPABILITY_CHANNELS_V1: u32 = 1 << 2;
pub const CAPABILITY_FILES_V1: u32 = 1 << 3;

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

/// Opaque 128-bit stealth channel tag derived from `(room_name, passphrase)`.
/// Reveals neither the room name nor passphrase to outsiders sniffing BLE traffic.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoomTag(pub [u8; 16]);

impl RoomTag {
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

    pub fn short(&self) -> String {
        hex::encode_upper(&self.0[..4])
    }
}

impl fmt::Debug for RoomTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoomTag({})", self.short())
    }
}

impl fmt::Display for RoomTag {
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
    Channel(RoomTag),
}

/// Inner plaintext encrypted inside `WirePacket::DirectMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmPlaintext {
    pub timestamp_ms: i64,
    pub body: String,
    pub reply_to: Option<[u8; 16]>,
}

/// Inner plaintext encrypted inside `WirePacket::ChannelMessage`.
/// Signed by the sender's Ed25519 key so members inside a shared room cannot spoof each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPlaintext {
    pub sender_pubkey: [u8; 32],
    pub sender_name: String,
    pub timestamp_ms: i64,
    pub body: String,
    pub reply_to: Option<[u8; 16]>,
    pub signature: Vec<u8>,
}

/// Destination context for a BLE file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileTarget {
    /// Public `#nearby` room (plaintext filename & chunks, verified via signature + SHA-256).
    Nearby,
    /// End-to-end encrypted 1-on-1 DM transfer (double-DH X25519 + ChaCha20-Poly1305).
    Direct {
        recipient_id: PeerId,
        sender_x25519_ephemeral: [u8; 32],
    },
    /// Passphrase-encrypted stealth `#channel` transfer (room key + ChaCha20-Poly1305).
    Channel { room_tag: RoomTag },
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
        reply_to: Option<[u8; 16]>,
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

    /// Passphrase-encrypted stealth `#channel` message.
    ChannelMessage {
        msg_id: [u8; 16],
        room_tag: RoomTag,
        sender_id: PeerId,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },

    /// Signed file transfer offer; receiver must accept before chunks stream.
    FileOffer {
        transfer_id: [u8; 16],
        sender_id: PeerId,
        sender_pubkey: [u8; 32],
        sender_name: String,
        target: FileTarget,
        /// Random nonce used to encrypt `filename_bytes` for `Direct` and `Channel` targets.
        filename_nonce: [u8; 12],
        /// Plaintext UTF-8 for `Nearby`; ChaCha20-Poly1305 ciphertext for `Direct` and `Channel`.
        filename_bytes: Vec<u8>,
        total_bytes: u64,
        total_chunks: u32,
        sha256: [u8; 32],
        timestamp_ms: i64,
        signature: Vec<u8>,
    },

    /// Signed accept/decline response to a `FileOffer`.
    FileDecision {
        transfer_id: [u8; 16],
        sender_id: PeerId,
        responder_id: PeerId,
        accepted: bool,
        signature: Vec<u8>,
    },

    /// One chunk of a file transfer (plaintext for Nearby, AEAD-encrypted for Direct & Channel).
    FileChunk {
        transfer_id: [u8; 16],
        sender_id: PeerId,
        seq: u32,
        total_chunks: u32,
        data: Vec<u8>,
    },

    /// Progress / flow-control acknowledgement from receiver back to sender.
    FileChunkAck {
        transfer_id: [u8; 16],
        responder_id: PeerId,
        /// Highest contiguous chunk count received (`0..=total_chunks`).
        received_contiguous: u32,
        completed: bool,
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
