pub mod mock;

#[cfg(target_os = "linux")]
pub mod linux_bluez;
#[cfg(target_os = "macos")]
pub mod macos_corebt;
#[cfg(target_os = "windows")]
pub mod windows_winrt;

use relay0_protocol::WirePacket;
use thiserror::Error;
use tokio::sync::mpsc;

pub const DEFAULT_MOCK_HUB_ADDR: &str = "127.0.0.1:49049";

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport channel closed")]
    Closed,
    #[error("bluetooth backend unavailable: {0}")]
    Unavailable(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportMode {
    /// Local virtual BLE radio bus (runs BLE MTU chunking/reassembly over localhost).
    Mock { hub_addr: String },
    /// Native OS BLE dual-role GATT transport (no OS pairing required).
    Ble,
    /// Try native BLE first; fall back to Mock virtual BLE bus if no BT adapter is available.
    Auto { hub_addr: String },
}

#[derive(Debug, Clone)]
pub enum TransportEvent {
    RadioStateChanged {
        active: bool,
        backend: String,
        detail: String,
    },
    PeerDiscovered {
        link_id: String,
        rssi: i16,
    },
    PeerLost {
        link_id: String,
    },
    PacketReceived {
        link_id: String,
        rssi: i16,
        packet: WirePacket,
    },
}

#[derive(Debug)]
pub(crate) enum TransportCommand {
    Broadcast(WirePacket),
    SendToLink { link_id: String, packet: WirePacket },
    SetRadioEnabled(bool),
    Shutdown,
}

/// Clonable handle used by the app engine to send packets and control the BLE radio.
#[derive(Clone)]
pub struct TransportHandle {
    tx: mpsc::Sender<TransportCommand>,
    backend_name: String,
}

impl TransportHandle {
    pub(crate) fn new(tx: mpsc::Sender<TransportCommand>, backend_name: impl Into<String>) -> Self {
        Self {
            tx,
            backend_name: backend_name.into(),
        }
    }

    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    pub async fn broadcast(&self, packet: WirePacket) -> Result<(), TransportError> {
        self.tx
            .send(TransportCommand::Broadcast(packet))
            .await
            .map_err(|_| TransportError::Closed)
    }

    pub async fn send_to_link(
        &self,
        link_id: String,
        packet: WirePacket,
    ) -> Result<(), TransportError> {
        self.tx
            .send(TransportCommand::SendToLink { link_id, packet })
            .await
            .map_err(|_| TransportError::Closed)
    }

    pub async fn set_radio_enabled(&self, enabled: bool) -> Result<(), TransportError> {
        self.tx
            .send(TransportCommand::SetRadioEnabled(enabled))
            .await
            .map_err(|_| TransportError::Closed)
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(TransportCommand::Shutdown).await;
    }
}

/// Start the requested transport backend and return `(TransportHandle, event_receiver)`.
pub async fn start_transport(
    mode: TransportMode,
    local_node_tag: String,
) -> Result<(TransportHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    match mode {
        TransportMode::Mock { hub_addr } => Ok(mock::start_mock_transport(hub_addr, local_node_tag).await),
        TransportMode::Ble => start_platform_ble(local_node_tag).await,
        TransportMode::Auto { hub_addr } => match start_platform_ble(local_node_tag.clone()).await {
            Ok(pair) => Ok(pair),
            Err(err) => {
                tracing::warn!("Native BLE unavailable ({err}); falling back to Mock BLE radio bus");
                Ok(mock::start_mock_transport(hub_addr, local_node_tag).await)
            }
        },
    }
}

async fn start_platform_ble(
    local_node_tag: String,
) -> Result<(TransportHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    #[cfg(target_os = "linux")]
    {
        linux_bluez::start_bluez_transport(local_node_tag).await
    }
    #[cfg(target_os = "windows")]
    {
        windows_winrt::start_winrt_transport(local_node_tag).await
    }
    #[cfg(target_os = "macos")]
    {
        macos_corebt::start_corebt_transport(local_node_tag).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = local_node_tag;
        Err(TransportError::Unavailable(
            "Unsupported operating system for native BLE".into(),
        ))
    }
}
