pub mod chunk;
pub mod packet;

pub use chunk::{ChunkError, ChunkFrame, Reassembler, CHUNK_HEADER_LEN, DEFAULT_BLE_MTU_PAYLOAD};
pub use packet::{
    ChannelPlaintext, DeliveryStatus, DmPlaintext, FileTarget, PeerId, RoomTag, TypingTarget,
    WirePacket, CAPABILITY_CHANNELS_V1, CAPABILITY_E2EE_V1, CAPABILITY_FILES_V1,
    CAPABILITY_TYPING, PROTOCOL_VERSION,
};

/// Custom BLE GATT Service UUID for Relay0 ("RELAY0-BLE" encoded in hex).
/// Shared identically across Linux (BlueZ), Windows (WinRT), and macOS (CoreBluetooth).
pub const RELAY0_SERVICE_UUID: &str = "52454c41-5930-424c-4500-000000000001";

/// Bidirectional GATT Characteristic UUID (WriteWithoutResponse + Write + Notify).
pub const RELAY0_DATA_CHAR_UUID: &str = "52454c41-5930-424c-4500-000000000002";

/// Read-only Beacon Characteristic UUID (optional quick identity read).
pub const RELAY0_BEACON_CHAR_UUID: &str = "52454c41-5930-424c-4500-000000000003";

/// Maximum serialized WirePacket size accepted by reassembler (64 KiB).
pub const MAX_PACKET_BYTES: usize = 64 * 1024;

/// Maximum file transfer size over BLE in v0.2 (5 MiB).
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Plaintext chunk size per `WirePacket::FileChunk` packet (8 KiB).
pub const FILE_CHUNK_SIZE: usize = 8 * 1024;
