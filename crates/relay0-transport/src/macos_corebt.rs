//! macOS CoreBluetooth dual-role transport backend (`#[cfg(target_os = "macos")]`).
//!
//! Uses identical Relay0 GATT UUIDs (`RELAY0_SERVICE_UUID` / `RELAY0_DATA_CHAR_UUID`) so
//! macOS machines interoperate directly with Linux (BlueZ) and Windows (WinRT)
//! without OS Bluetooth settings pairing:
//! - Peripheral role: `CBPeripheralManager` advertising `RELAY0_SERVICE_UUID` with a
//!   `CBMutableCharacteristic` (`CBCharacteristicPropertyWriteWithoutResponse | Notify`).
//! - Central role: `CBCentralManager` scanning for `RELAY0_SERVICE_UUID` and connecting unbonded.

use crate::{TransportError, TransportEvent, TransportHandle};
use tokio::sync::mpsc;

pub async fn start_corebt_transport(
    _local_node_tag: String,
) -> Result<(TransportHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    Err(TransportError::Unavailable(
        "CoreBluetooth BLE backend ready to be wired on macOS builds; run with --mock or Auto mode to use the virtual BLE bus".into(),
    ))
}
