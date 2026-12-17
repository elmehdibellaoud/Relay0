//! Windows WinRT dual-role BLE GATT transport backend (`#[cfg(target_os = "windows")]`).
//!
//! Interoperates directly with Linux (BlueZ), Windows (WinRT), and macOS (CoreBluetooth)
//! using identical Relay0 GATT UUIDs without OS Bluetooth settings pairing:
//! - Peripheral role: `GattServiceProvider` with `GattProtectionLevel::Plain`
//!   (`Read | WriteWithoutResponse | Write | Notify`).
//! - Central role: `BluetoothLEAdvertisementWatcher` (Active scan) + unbonded
//!   `BluetoothLEDevice::FromBluetoothAddressAsync` + `ValueChanged` notifications
//!   + dynamic `GattSession::MaxPduSize` MTU chunking.

use crate::{TransportCommand, TransportError, TransportEvent, TransportHandle};
use relay0_protocol::{
    ChunkFrame, Reassembler, WirePacket, CHUNK_HEADER_LEN, DEFAULT_BLE_MTU_PAYLOAD,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows::core::{GUID, HRESULT, HSTRING};
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCharacteristicProperties,
    GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus,
    GattDeviceService, GattLocalCharacteristic, GattLocalCharacteristicParameters,
    GattProtectionLevel, GattReadRequestedEventArgs, GattServiceProvider,
    GattServiceProviderAdvertisingParameters, GattSession, GattValueChangedEventArgs,
    GattWriteOption, GattWriteRequestedEventArgs,
};
use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothCacheMode, BluetoothError, BluetoothLEDevice};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};

/// Matches `RELAY0_SERVICE_UUID`: `52454c41-5930-424c-4500-000000000001`.
const RELAY0_SERVICE_GUID: GUID = GUID::from_u128(0x52454c41_5930_424c_4500_000000000001);
/// Matches `RELAY0_DATA_CHAR_UUID`: `52454c41-5930-424c-4500-000000000002`.
const RELAY0_DATA_CHAR_GUID: GUID = GUID::from_u128(0x52454c41_5930_424c_4500_000000000002);

const PEER_STALE_TIMEOUT: Duration = Duration::from_secs(22);

struct WinRemoteLink {
    /// Kept alive so Windows does not tear down the BLE GATT session.
    _device: BluetoothLEDevice,
    /// Kept alive so Windows keeps GATT characteristic notifications subscribed.
    _service: GattDeviceService,
    characteristic: GattCharacteristic,
    mtu_payload: usize,
    last_seen: Instant,
}

enum WinInternalEvent {
    AdvSeen {
        bt_addr: u64,
        rssi: i16,
    },
    Connected {
        bt_addr: u64,
        link_id: String,
        rssi: i16,
        device: BluetoothLEDevice,
        service: GattDeviceService,
        characteristic: GattCharacteristic,
        mtu_payload: usize,
    },
    ConnectFailed {
        bt_addr: u64,
    },
}

pub async fn start_winrt_transport(
    _local_node_tag: String,
) -> Result<(TransportHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    // Probe default Bluetooth adapter on a blocking thread so we fail fast into fallback if absent.
    let (central_ok, peripheral_ok) = tokio::task::spawn_blocking(|| -> Result<(bool, bool), String> {
        let op = BluetoothAdapter::GetDefaultAsync().map_err(|e| e.to_string())?;
        let adapter = op.get().map_err(|e| e.to_string())?;
        let central = adapter.IsCentralRoleSupported().unwrap_or(false);
        let peripheral = adapter.IsPeripheralRoleSupported().unwrap_or(false);
        Ok((central, peripheral))
    })
    .await
    .map_err(|e| TransportError::Unavailable(format!("WinRT probe join error: {e}")))?
    .map_err(|e| TransportError::Unavailable(format!("No Windows Bluetooth LE adapter: {e}")))?;

    if !central_ok && !peripheral_ok {
        return Err(TransportError::Unavailable(
            "Windows Bluetooth adapter supports neither BLE Central nor Peripheral role".into(),
        ));
    }

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<TransportCommand>(128);
    let (evt_tx, evt_rx) = mpsc::channel::<TransportEvent>(256);
    let (int_tx, mut int_rx) = mpsc::unbounded_channel::<WinInternalEvent>();

    let reassembler = Arc::new(Mutex::new(Reassembler::new()));

    // Setup Peripheral GATT Server (if supported by adapter).
    let peripheral_setup = if peripheral_ok {
        let r_clone = Arc::clone(&reassembler);
        let evt_clone = evt_tx.clone();
        tokio::task::spawn_blocking(move || setup_gatt_server(r_clone, evt_clone))
            .await
            .ok()
            .and_then(|res| match res {
                Ok(pair) => Some(pair),
                Err(err) => {
                    tracing::warn!("Windows BLE peripheral GATT server unavailable ({err}); continuing in Central-only mode");
                    None
                }
            })
    } else {
        tracing::warn!("Windows Bluetooth adapter does not report BLE Peripheral role support; using Central role");
        None
    };

    // Setup Central Advertisement Watcher.
    let watcher_opt = if central_ok {
        let int_clone = int_tx.clone();
        tokio::task::spawn_blocking(move || setup_adv_watcher(int_clone))
            .await
            .ok()
            .and_then(|res| match res {
                Ok(w) => Some(w),
                Err(err) => {
                    tracing::warn!("Windows BLE advertisement watcher failed ({err})");
                    None
                }
            })
    } else {
        None
    };

    if peripheral_setup.is_none() && watcher_opt.is_none() {
        return Err(TransportError::Unavailable(
            "Failed to start both Windows BLE GATT server and LE scanner".into(),
        ));
    }

    let role_desc = match (watcher_opt.is_some(), peripheral_setup.is_some()) {
        (true, true) => "Advertising & scanning via WinRT BLE (no OS pairing)",
        (true, false) => "Scanning via WinRT BLE (Central-only adapter, no OS pairing)",
        (false, true) => "Advertising via WinRT BLE (Peripheral-only adapter, no OS pairing)",
        (false, false) => "WinRT BLE inactive",
    };

    tokio::spawn(async move {
        let (service_provider, local_char) = match peripheral_setup {
            Some((sp, lc)) => (Some(sp), Some(lc)),
            None => (None, None),
        };
        let watcher = watcher_opt;

        let _ = evt_tx
            .send(TransportEvent::RadioStateChanged {
                active: true,
                backend: "Windows WinRT BLE".into(),
                detail: role_desc.to_string(),
            })
            .await;

        let mut radio_enabled = true;
        let mut seen_addrs: HashMap<u64, Instant> = HashMap::new();
        let mut connecting_addrs: HashSet<u64> = HashSet::new();
        let mut remote_links: HashMap<String, WinRemoteLink> = HashMap::new();
        let mut addr_to_link: HashMap<u64, String> = HashMap::new();
        let mut reaper = tokio::time::interval(Duration::from_secs(4));

        loop {
            tokio::select! {
                _ = reaper.tick(), if radio_enabled => {
                    let now = Instant::now();
                    let stale: Vec<u64> = seen_addrs
                        .iter()
                        .filter(|(_, ts)| now.duration_since(**ts) > PEER_STALE_TIMEOUT)
                        .map(|(addr, _)| *addr)
                        .collect();
                    for addr in stale {
                        seen_addrs.remove(&addr);
                        connecting_addrs.remove(&addr);
                        if let Some(link_id) = addr_to_link.remove(&addr) {
                            remote_links.remove(&link_id);
                            let _ = evt_tx.send(TransportEvent::PeerLost { link_id }).await;
                        }
                    }
                }
                Some(ievt) = int_rx.recv() => {
                    match ievt {
                        WinInternalEvent::AdvSeen { bt_addr, rssi } => {
                            if !radio_enabled {
                                continue;
                            }
                            let now = Instant::now();
                            let is_new = !seen_addrs.contains_key(&bt_addr);
                            seen_addrs.insert(bt_addr, now);
                            let link_id = format!("win-ble-{bt_addr:012X}");

                            if let Some(link) = remote_links.get_mut(&link_id) {
                                link.last_seen = now;
                            }

                            if is_new {
                                addr_to_link.insert(bt_addr, link_id.clone());
                                let _ = evt_tx.send(TransportEvent::PeerDiscovered {
                                    link_id: link_id.clone(),
                                    rssi,
                                }).await;
                            }

                            if !remote_links.contains_key(&link_id) && connecting_addrs.insert(bt_addr) {
                                let int_c = int_tx.clone();
                                let r_c = Arc::clone(&reassembler);
                                let evt_c = evt_tx.clone();
                                let lid_c = link_id.clone();
                                tokio::task::spawn_blocking(move || {
                                    match connect_remote_peer(bt_addr, &lid_c, rssi, r_c, evt_c) {
                                        Ok((device, service, characteristic, mtu_payload)) => {
                                            let _ = int_c.send(WinInternalEvent::Connected {
                                                bt_addr,
                                                link_id: lid_c,
                                                rssi,
                                                device,
                                                service,
                                                characteristic,
                                                mtu_payload,
                                            });
                                        }
                                        Err(err) => {
                                            tracing::debug!("WinRT unbonded connect to {lid_c} failed: {err}");
                                            let _ = int_c.send(WinInternalEvent::ConnectFailed { bt_addr });
                                        }
                                    }
                                });
                            }
                        }
                        WinInternalEvent::Connected {
                            bt_addr,
                            link_id,
                            rssi,
                            device,
                            service,
                            characteristic,
                            mtu_payload,
                        } => {
                            connecting_addrs.remove(&bt_addr);
                            seen_addrs.insert(bt_addr, Instant::now());
                            addr_to_link.insert(bt_addr, link_id.clone());
                            remote_links.insert(
                                link_id.clone(),
                                WinRemoteLink {
                                    _device: device,
                                    _service: service,
                                    characteristic,
                                    mtu_payload,
                                    last_seen: Instant::now(),
                                },
                            );
                            // Re-notify engine now that GATT characteristic is ready so Hello is sent immediately.
                            let _ = evt_tx.send(TransportEvent::PeerDiscovered { link_id, rssi }).await;
                        }
                        WinInternalEvent::ConnectFailed { bt_addr } => {
                            connecting_addrs.remove(&bt_addr);
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TransportCommand::Broadcast(packet)) => {
                            if !radio_enabled {
                                continue;
                            }
                            let Ok(bytes) = packet.to_bytes() else {
                                continue;
                            };
                            if let Some(lc) = local_char.clone() {
                                let b = bytes.clone();
                                tokio::task::spawn_blocking(move || {
                                    notify_local_subscribers(&lc, &b, DEFAULT_BLE_MTU_PAYLOAD);
                                });
                            }
                            let targets: Vec<(GattCharacteristic, usize)> = remote_links
                                .values()
                                .map(|l| (l.characteristic.clone(), l.mtu_payload))
                                .collect();
                            if !targets.is_empty() {
                                tokio::task::spawn_blocking(move || {
                                    for (ch, mtu) in targets {
                                        write_bytes_to_winrt_char(&ch, &bytes, mtu);
                                    }
                                });
                            }
                        }
                        Some(TransportCommand::SendToLink { link_id, packet }) => {
                            if !radio_enabled {
                                continue;
                            }
                            let Ok(bytes) = packet.to_bytes() else {
                                continue;
                            };
                            if let Some(link) = remote_links.get(&link_id) {
                                let ch = link.characteristic.clone();
                                let mtu = link.mtu_payload;
                                tokio::task::spawn_blocking(move || {
                                    write_bytes_to_winrt_char(&ch, &bytes, mtu);
                                });
                            } else if let Some(lc) = local_char.clone() {
                                tokio::task::spawn_blocking(move || {
                                    notify_local_subscribers(&lc, &bytes, DEFAULT_BLE_MTU_PAYLOAD);
                                });
                            }
                        }
                        Some(TransportCommand::SetRadioEnabled(enabled)) => {
                            radio_enabled = enabled;
                            if let Some(w) = &watcher {
                                if enabled {
                                    let _ = w.Start();
                                } else {
                                    let _ = w.Stop();
                                }
                            }
                            if let Some(sp) = &service_provider {
                                if enabled {
                                    let _ = start_provider_advertising(sp);
                                } else {
                                    let _ = sp.StopAdvertising();
                                }
                            }
                            if !enabled {
                                for (_, lid) in addr_to_link.drain() {
                                    let _ = evt_tx.send(TransportEvent::PeerLost { link_id: lid }).await;
                                }
                                seen_addrs.clear();
                                connecting_addrs.clear();
                                remote_links.clear();
                            }
                            let _ = evt_tx
                                .send(TransportEvent::RadioStateChanged {
                                    active: enabled,
                                    backend: "Windows WinRT BLE".into(),
                                    detail: if enabled {
                                        role_desc.to_string()
                                    } else {
                                        "BLE radio paused".into()
                                    },
                                })
                                .await;
                        }
                        Some(TransportCommand::Shutdown) | None => {
                            if let Some(w) = &watcher {
                                let _ = w.Stop();
                            }
                            if let Some(sp) = &service_provider {
                                let _ = sp.StopAdvertising();
                            }
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((TransportHandle::new(cmd_tx, "Windows WinRT BLE"), evt_rx))
}

fn start_provider_advertising(provider: &GattServiceProvider) -> windows::core::Result<()> {
    let adv_params = GattServiceProviderAdvertisingParameters::new()?;
    adv_params.SetIsDiscoverable(true)?;
    adv_params.SetIsConnectable(true)?;
    provider.StartAdvertisingWithParameters(&adv_params)
}

fn setup_gatt_server(
    reassembler: Arc<Mutex<Reassembler>>,
    evt_tx: mpsc::Sender<TransportEvent>,
) -> windows::core::Result<(GattServiceProvider, GattLocalCharacteristic)> {
    let sp_result = GattServiceProvider::CreateAsync(RELAY0_SERVICE_GUID)?.get()?;
    if sp_result.Error()? != BluetoothError::Success {
        return Err(win_err("GattServiceProvider::CreateAsync failed"));
    }
    let provider = sp_result.ServiceProvider()?;

    let params = GattLocalCharacteristicParameters::new()?;
    params.SetCharacteristicProperties(
        GattCharacteristicProperties::Read
            | GattCharacteristicProperties::WriteWithoutResponse
            | GattCharacteristicProperties::Write
            | GattCharacteristicProperties::Notify,
    )?;
    // Plain protection = NO OS Bluetooth pairing/bonding required!
    params.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
    params.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;

    let char_result = provider
        .Service()?
        .CreateCharacteristicAsync(RELAY0_DATA_CHAR_GUID, &params)?
        .get()?;
    if char_result.Error()? != BluetoothError::Success {
        return Err(win_err("CreateCharacteristicAsync failed"));
    }
    let local_char = char_result.Characteristic()?;

    // Handle read requests gracefully so remote GATT browsers/clients don't error.
    let read_handler = TypedEventHandler::<GattLocalCharacteristic, GattReadRequestedEventArgs>::new(
        |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    if let Ok(buf) = bytes_to_ibuffer(&[]) {
                        let _ = req.RespondWithValue(&buf);
                    }
                }
                let _ = deferral.Complete();
            }
            Ok(())
        },
    );
    local_char.ReadRequested(&read_handler)?;

    // Handle incoming unbonded BLE chunk writes from remote Relay0 peers (Linux/Windows/macOS).
    let write_handler =
        TypedEventHandler::<GattLocalCharacteristic, GattWriteRequestedEventArgs>::new(
            move |_sender, args| {
                if let Some(args) = args {
                    let deferral = args.GetDeferral()?;
                    let link_id = args
                        .Session()
                        .and_then(|s| s.DeviceId())
                        .and_then(|d| d.Id())
                        .map(|h| format!("win-central-{}", h.to_string_lossy()))
                        .unwrap_or_else(|_| "win-ble-central".to_string());

                    if let Ok(req) = args.GetRequestAsync()?.get() {
                        if let Ok(buf) = req.Value() {
                            if let Ok(raw) = ibuffer_to_bytes(&buf) {
                                let assembled = reassembler
                                    .lock()
                                    .ok()
                                    .and_then(|mut r| r.push_raw(&link_id, &raw).ok().flatten());
                                if let Some(full_bytes) = assembled {
                                    if let Ok(packet) = WirePacket::from_bytes(&full_bytes) {
                                        let _ = evt_tx.try_send(TransportEvent::PacketReceived {
                                            link_id,
                                            rssi: -58,
                                            packet,
                                        });
                                    }
                                }
                            }
                        }
                        if req.Option().ok() == Some(GattWriteOption::WriteWithResponse) {
                            let _ = req.Respond();
                        }
                    }
                    let _ = deferral.Complete();
                }
                Ok(())
            },
        );
    local_char.WriteRequested(&write_handler)?;

    start_provider_advertising(&provider)?;
    Ok((provider, local_char))
}

fn setup_adv_watcher(
    int_tx: mpsc::UnboundedSender<WinInternalEvent>,
) -> windows::core::Result<BluetoothLEAdvertisementWatcher> {
    let watcher = BluetoothLEAdvertisementWatcher::new()?;
    watcher.SetScanningMode(BluetoothLEScanningMode::Active)?;

    let handler = TypedEventHandler::<
        BluetoothLEAdvertisementWatcher,
        BluetoothLEAdvertisementReceivedEventArgs,
    >::new(move |_watcher, args| {
        if let Some(args) = args {
            let mut matches_relay0 = false;
            if let Ok(adv) = args.Advertisement() {
                if let Ok(uuids) = adv.ServiceUuids() {
                    for uuid in uuids {
                        if uuid == RELAY0_SERVICE_GUID {
                            matches_relay0 = true;
                            break;
                        }
                    }
                }
            }
            if matches_relay0 {
                let bt_addr = args.BluetoothAddress().unwrap_or(0);
                let rssi = args.RawSignalStrengthInDBm().unwrap_or(-65);
                if bt_addr != 0 {
                    let _ = int_tx.send(WinInternalEvent::AdvSeen { bt_addr, rssi });
                }
            }
        }
        Ok(())
    });
    watcher.Received(&handler)?;
    watcher.Start()?;
    Ok(watcher)
}

fn connect_remote_peer(
    bt_addr: u64,
    link_id: &str,
    rssi: i16,
    reassembler: Arc<Mutex<Reassembler>>,
    evt_tx: mpsc::Sender<TransportEvent>,
) -> windows::core::Result<(BluetoothLEDevice, GattDeviceService, GattCharacteristic, usize)> {
    // Unbonded BLE connection — no OS pairing dialog!
    let device = BluetoothLEDevice::FromBluetoothAddressAsync(bt_addr)?.get()?;

    let mtu_payload = device
        .BluetoothDeviceId()
        .and_then(|id| GattSession::FromDeviceIdAsync(&id)?.get())
        .and_then(|sess| sess.MaxPduSize())
        .map(|pdu| (pdu as usize).saturating_sub(3).clamp(20, 509))
        .unwrap_or(DEFAULT_BLE_MTU_PAYLOAD);

    let services_res = device
        .GetGattServicesForUuidWithCacheModeAsync(RELAY0_SERVICE_GUID, BluetoothCacheMode::Uncached)?
        .get()?;
    let services = services_res.Services()?;
    if services.Size()? == 0 {
        return Err(win_err("Relay0 GATT service not found on remote peer"));
    }
    let service = services.GetAt(0)?;

    let chars_res = service
        .GetCharacteristicsForUuidWithCacheModeAsync(
            RELAY0_DATA_CHAR_GUID,
            BluetoothCacheMode::Uncached,
        )?
        .get()?;
    let chars = chars_res.Characteristics()?;
    if chars.Size()? == 0 {
        return Err(win_err("Relay0 GATT data characteristic not found on remote peer"));
    }
    let characteristic = chars.GetAt(0)?;

    // Subscribe to notifications so bidirectional messaging works even over asymmetric links.
    let lid = link_id.to_string();
    let val_handler = TypedEventHandler::<GattCharacteristic, GattValueChangedEventArgs>::new(
        move |_ch, args| {
            if let Some(args) = args {
                if let Ok(buf) = args.CharacteristicValue() {
                    if let Ok(raw) = ibuffer_to_bytes(&buf) {
                        let assembled = reassembler
                            .lock()
                            .ok()
                            .and_then(|mut r| r.push_raw(&lid, &raw).ok().flatten());
                        if let Some(full_bytes) = assembled {
                            if let Ok(packet) = WirePacket::from_bytes(&full_bytes) {
                                let _ = evt_tx.try_send(TransportEvent::PacketReceived {
                                    link_id: lid.clone(),
                                    rssi,
                                    packet,
                                });
                            }
                        }
                    }
                }
            }
            Ok(())
        },
    );
    let _ = characteristic.ValueChanged(&val_handler);
    let _ = characteristic
        .WriteClientCharacteristicConfigurationDescriptorAsync(
            GattClientCharacteristicConfigurationDescriptorValue::Notify,
        )
        .and_then(|op| op.get());

    Ok((device, service, characteristic, mtu_payload))
}

fn write_bytes_to_winrt_char(ch: &GattCharacteristic, bytes: &[u8], mtu_payload: usize) {
    let safe_mtu = mtu_payload.clamp(CHUNK_HEADER_LEN + 9, 509);
    let Ok(chunks) = ChunkFrame::split_payload(bytes, safe_mtu) else {
        return;
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let Ok(buf) = bytes_to_ibuffer(&chunk.encode()) else {
            break;
        };
        let ok = ch
            .WriteValueWithOptionAsync(&buf, GattWriteOption::WriteWithoutResponse)
            .and_then(|op| op.get())
            .map(|s| s == GattCommunicationStatus::Success)
            .unwrap_or(false);
        if !ok {
            let fallback_ok = ch
                .WriteValueWithOptionAsync(&buf, GattWriteOption::WriteWithResponse)
                .and_then(|op| op.get())
                .map(|s| s == GattCommunicationStatus::Success)
                .unwrap_or(false);
            if !fallback_ok {
                break;
            }
        }
        if idx + 1 < chunks.len() {
            std::thread::sleep(Duration::from_millis(4));
        }
    }
}

fn notify_local_subscribers(lc: &GattLocalCharacteristic, bytes: &[u8], mtu_payload: usize) {
    let safe_mtu = mtu_payload.clamp(CHUNK_HEADER_LEN + 9, 509);
    let Ok(chunks) = ChunkFrame::split_payload(bytes, safe_mtu) else {
        return;
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let Ok(buf) = bytes_to_ibuffer(&chunk.encode()) else {
            break;
        };
        let _ = lc.NotifyValueAsync(&buf).and_then(|op| op.get());
        if idx + 1 < chunks.len() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn win_err(msg: &str) -> windows::core::Error {
    windows::core::Error::new(HRESULT(0x80004005u32 as i32), HSTRING::from(msg))
}

fn bytes_to_ibuffer(data: &[u8]) -> windows::core::Result<IBuffer> {
    let writer = DataWriter::new()?;
    writer.WriteBytes(data)?;
    writer.DetachBuffer()
}

fn ibuffer_to_bytes(buf: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let reader = DataReader::FromBuffer(buf)?;
    let len = reader.UnconsumedBufferLength()? as usize;
    let mut out = vec![0u8; len];
    if len > 0 {
        reader.ReadBytes(&mut out)?;
    }
    Ok(out)
}
