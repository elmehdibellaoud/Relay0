use crate::{TransportCommand, TransportError, TransportEvent, TransportHandle};
use futures_util::StreamExt;
use relay0_protocol::{
    ChunkFrame, Reassembler, WirePacket, CHUNK_HEADER_LEN, DEFAULT_BLE_MTU_PAYLOAD,
    RELAY0_DATA_CHAR_UUID, RELAY0_SERVICE_UUID,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{interval, sleep, Duration};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{interface, Connection, Proxy};

const GATT_APP_PATH: &str = "/app/relay0/gatt";
const GATT_SERVICE_PATH: &str = "/app/relay0/gatt/service0";
const GATT_CHAR_PATH: &str = "/app/relay0/gatt/service0/char0";
const ADV_PATH: &str = "/app/relay0/adv0";

/// BlueZ LE Advertisement object (unbonded peripheral beacon advertising RELAY0_SERVICE_UUID).
struct Relay0Advertisement {
    local_name: String,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl Relay0Advertisement {
    #[zbus(name = "Release")]
    fn release(&self) {
        tracing::info!("BlueZ released Relay0 LE advertisement");
    }

    #[zbus(property, name = "Type")]
    fn adv_type(&self) -> String {
        "peripheral".to_string()
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![RELAY0_SERVICE_UUID.to_string()]
    }

    #[zbus(property, name = "LocalName")]
    fn local_name(&self) -> String {
        self.local_name.clone()
    }

    #[zbus(property, name = "Discoverable")]
    fn discoverable(&self) -> bool {
        true
    }
}

/// BlueZ GATT Service object (`org.bluez.GattService1`).
struct Relay0GattService;

#[interface(name = "org.bluez.GattService1")]
impl Relay0GattService {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        RELAY0_SERVICE_UUID.to_string()
    }

    #[zbus(property, name = "Primary")]
    fn primary(&self) -> bool {
        true
    }
}

/// BlueZ GATT Characteristic object (`org.bluez.GattCharacteristic1`).
/// Accepts unbonded writes (`write-without-response`, `write`) and pushes notifications (`notify`).
struct Relay0GattCharacteristic {
    evt_tx: mpsc::Sender<TransportEvent>,
    reassembler: Arc<Mutex<Reassembler>>,
    value: Arc<Mutex<Vec<u8>>>,
    notifying: Arc<Mutex<bool>>,
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl Relay0GattCharacteristic {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        RELAY0_DATA_CHAR_UUID.to_string()
    }

    #[zbus(property, name = "Service")]
    fn service(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(GATT_SERVICE_PATH).expect("valid GATT service path")
    }

    #[zbus(property, name = "Flags")]
    fn flags(&self) -> Vec<String> {
        vec![
            "read".to_string(),
            "write-without-response".to_string(),
            "write".to_string(),
            "notify".to_string(),
        ]
    }

    #[zbus(property, name = "Value")]
    async fn value(&self) -> Vec<u8> {
        self.value.lock().await.clone()
    }

    #[zbus(name = "ReadValue")]
    async fn read_value(
        &self,
        _options: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<Vec<u8>> {
        Ok(self.value.lock().await.clone())
    }

    #[zbus(name = "WriteValue")]
    async fn write_value(
        &self,
        value: Vec<u8>,
        options: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<()> {
        let device_tag = options
            .get("device")
            .and_then(|v| v.downcast_ref::<ObjectPath>().ok())
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "ble-central".to_string());

        let assembled = {
            let mut r = self.reassembler.lock().await;
            r.push_raw(&device_tag, &value)
        };

        match assembled {
            Ok(Some(full_bytes)) => {
                if let Ok(packet) = WirePacket::from_bytes(&full_bytes) {
                    let _ = self
                        .evt_tx
                        .send(TransportEvent::PacketReceived {
                            link_id: device_tag,
                            rssi: -60,
                            packet,
                        })
                        .await;
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!("BlueZ GATT chunk error from {device_tag}: {err}");
            }
        }
        Ok(())
    }

    #[zbus(name = "StartNotify")]
    async fn start_notify(&self) -> zbus::fdo::Result<()> {
        *self.notifying.lock().await = true;
        tracing::debug!("Remote BLE central subscribed to Relay0 notifications");
        Ok(())
    }

    #[zbus(name = "StopNotify")]
    async fn stop_notify(&self) -> zbus::fdo::Result<()> {
        *self.notifying.lock().await = false;
        tracing::debug!("Remote BLE central unsubscribed from Relay0 notifications");
        Ok(())
    }
}

struct RemoteBleLink {
    char_path: String,
    mtu_payload: usize,
    notify_task: Option<JoinHandle<()>>,
}

/// Start the native Linux BlueZ dual-role BLE GATT transport (no OS pairing required).
pub async fn start_bluez_transport(
    local_node_tag: String,
) -> Result<(TransportHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    let conn = Connection::system()
        .await
        .map_err(|e| TransportError::Unavailable(format!("System D-Bus unavailable: {e}")))?;

    let adapter_path = find_bluez_adapter(&conn).await.ok_or_else(|| {
        TransportError::Unavailable("No Bluetooth adapter found via BlueZ (org.bluez)".into())
    })?;

    // Ensure adapter is powered on (best-effort).
    if let Ok(adapter_proxy) =
        Proxy::new(&conn, "org.bluez", adapter_path.as_str(), "org.bluez.Adapter1").await
    {
        let _ = adapter_proxy.set_property("Powered", Value::from(true)).await;
    }

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<TransportCommand>(128);
    let (evt_tx, evt_rx) = mpsc::channel::<TransportEvent>(256);

    let reassembler = Arc::new(Mutex::new(Reassembler::new()));
    let char_value = Arc::new(Mutex::new(Vec::new()));
    let notifying = Arc::new(Mutex::new(false));

    // Export GATT Application (ObjectManager + Service + Characteristic) and LE Advertisement.
    {
        let object_server = conn.object_server();
        let _ = object_server.at(GATT_APP_PATH, zbus::fdo::ObjectManager).await;
        let _ = object_server.at(GATT_SERVICE_PATH, Relay0GattService).await;
        let _ = object_server
            .at(
                GATT_CHAR_PATH,
                Relay0GattCharacteristic {
                    evt_tx: evt_tx.clone(),
                    reassembler: Arc::clone(&reassembler),
                    value: Arc::clone(&char_value),
                    notifying: Arc::clone(&notifying),
                },
            )
            .await;

        let adv_name = format!("R0-{}", local_node_tag.chars().take(8).collect::<String>());
        let _ = object_server
            .at(ADV_PATH, Relay0Advertisement { local_name: adv_name })
            .await;
    }

    // Register GATT Application + LE Advertisement with BlueZ.
    let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
    let gatt_mgr = Proxy::new(&conn, "org.bluez", adapter_path.as_str(), "org.bluez.GattManager1")
        .await
        .map_err(|e| TransportError::Unavailable(format!("BlueZ GattManager1 error: {e}")))?;
    if let Err(err) = gatt_mgr
        .call::<_, _, ()>(
            "RegisterApplication",
            &(ObjectPath::from_str_unchecked(GATT_APP_PATH), &empty_opts),
        )
        .await
    {
        tracing::warn!("BlueZ RegisterApplication warning: {err}");
    } else {
        tracing::info!("Registered Relay0 GATT service on {adapter_path}");
    }

    let adv_mgr = Proxy::new(
        &conn,
        "org.bluez",
        adapter_path.as_str(),
        "org.bluez.LEAdvertisingManager1",
    )
    .await
    .map_err(|e| {
        TransportError::Unavailable(format!("BlueZ LEAdvertisingManager1 error: {e}"))
    })?;
    if let Err(err) = adv_mgr
        .call::<_, _, ()>(
            "RegisterAdvertisement",
            &(ObjectPath::from_str_unchecked(ADV_PATH), &empty_opts),
        )
        .await
    {
        tracing::warn!("BlueZ RegisterAdvertisement warning: {err}");
    } else {
        tracing::info!("Registered Relay0 LE advertisement on {adapter_path}");
    }

    // Start LE discovery filtered for Relay0's custom GATT Service UUID (no pairing!).
    start_le_discovery(&conn, &adapter_path).await;

    let adapter_label = adapter_path.clone();
    tokio::spawn(async move {
        let _ = evt_tx
            .send(TransportEvent::RadioStateChanged {
                active: true,
                backend: "Linux BlueZ BLE".into(),
                detail: format!("Advertising & scanning on {adapter_label} (no OS pairing)"),
            })
            .await;

        let mut scan_tick = interval(Duration::from_secs(3));
        let mut radio_enabled = true;
        let mut remote_links: HashMap<String, RemoteBleLink> = HashMap::new();
        let mut seen_devices: HashSet<String> = HashSet::new();
        let mut connecting_devices: HashSet<String> = HashSet::new();

        loop {
            tokio::select! {
                _ = scan_tick.tick(), if radio_enabled => {
                    let discovered = scan_relay0_devices(&conn).await;
                    let current_set: HashSet<String> = discovered.iter().map(|d| d.dev_path.clone()).collect();

                    for dev in discovered {
                        if seen_devices.insert(dev.dev_path.clone()) {
                            let _ = evt_tx.send(TransportEvent::PeerDiscovered {
                                link_id: dev.dev_path.clone(),
                                rssi: dev.rssi,
                            }).await;
                        }

                        if let Some(cpath) = dev.char_path {
                            let mtu_payload = dev.mtu_payload;
                            let needs_setup = match remote_links.get(&dev.dev_path) {
                                Some(existing) => existing.char_path != cpath,
                                None => true,
                            };
                            if needs_setup {
                                connecting_devices.remove(&dev.dev_path);
                                let task = spawn_remote_notify_listener(
                                    conn.clone(),
                                    dev.dev_path.clone(),
                                    cpath.clone(),
                                    dev.rssi,
                                    Arc::clone(&reassembler),
                                    evt_tx.clone(),
                                );
                                if let Some(old) = remote_links.insert(
                                    dev.dev_path.clone(),
                                    RemoteBleLink {
                                        char_path: cpath,
                                        mtu_payload,
                                        notify_task: Some(task),
                                    },
                                ) {
                                    if let Some(t) = old.notify_task {
                                        t.abort();
                                    }
                                }
                                // Emit PeerDiscovered again once GATT characteristic is ready so engine sends Hello.
                                let _ = evt_tx.send(TransportEvent::PeerDiscovered {
                                    link_id: dev.dev_path.clone(),
                                    rssi: dev.rssi,
                                }).await;
                            } else if let Some(existing) = remote_links.get_mut(&dev.dev_path) {
                                existing.mtu_payload = mtu_payload;
                            }
                        } else if !dev.connected && connecting_devices.insert(dev.dev_path.clone()) {
                            // Unbonded GATT connect in background so we never block the scan loop.
                            let conn_c = conn.clone();
                            let dev_path = dev.dev_path.clone();
                            tokio::spawn(async move {
                                if let Ok(dev_proxy) = Proxy::new(&conn_c, "org.bluez", dev_path.as_str(), "org.bluez.Device1").await {
                                    tracing::debug!("Connecting unbonded to Relay0 BLE peer {dev_path}");
                                    let _ = dev_proxy.call::<_, _, ()>("Connect", &()).await;
                                }
                            });
                        }
                    }

                    // Report lost peers.
                    let lost: Vec<String> = seen_devices
                        .iter()
                        .filter(|d| !current_set.contains(*d))
                        .cloned()
                        .collect();
                    for d in lost {
                        seen_devices.remove(&d);
                        connecting_devices.remove(&d);
                        if let Some(link) = remote_links.remove(&d) {
                            if let Some(t) = link.notify_task {
                                t.abort();
                            }
                        }
                        let _ = evt_tx.send(TransportEvent::PeerLost { link_id: d }).await;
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
                            // 1. Notify any subscribed centrals connected to our peripheral GATT service.
                            if *notifying.lock().await {
                                // Conservative MTU for peripheral notifications (works with 247B+ and 20B fallback).
                                push_local_notification(&conn, &char_value, &bytes, DEFAULT_BLE_MTU_PAYLOAD).await;
                            }
                            // 2. Write to every discovered remote Relay0 peripheral using its negotiated MTU.
                            for link in remote_links.values() {
                                write_bytes_to_remote(&conn, &link.char_path, &bytes, link.mtu_payload).await;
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
                                write_bytes_to_remote(&conn, &link.char_path, &bytes, link.mtu_payload).await;
                            } else if *notifying.lock().await {
                                push_local_notification(&conn, &char_value, &bytes, DEFAULT_BLE_MTU_PAYLOAD).await;
                            }
                        }
                        Some(TransportCommand::SetRadioEnabled(enabled)) => {
                            radio_enabled = enabled;
                            if enabled {
                                start_le_discovery(&conn, &adapter_path).await;
                            } else if let Ok(adapter_proxy) = Proxy::new(&conn, "org.bluez", adapter_path.as_str(), "org.bluez.Adapter1").await {
                                let _ = adapter_proxy.call::<_, _, ()>("StopDiscovery", &()).await;
                            }
                            let _ = evt_tx
                                .send(TransportEvent::RadioStateChanged {
                                    active: enabled,
                                    backend: "Linux BlueZ BLE".into(),
                                    detail: if enabled {
                                        format!("Advertising & scanning on {adapter_label} (no OS pairing)")
                                    } else {
                                        "BLE radio paused".into()
                                    },
                                })
                                .await;
                        }
                        Some(TransportCommand::Shutdown) | None => {
                            for (_, link) in remote_links.drain() {
                                if let Some(t) = link.notify_task {
                                    t.abort();
                                }
                            }
                            if let Ok(adapter_proxy) = Proxy::new(&conn, "org.bluez", adapter_path.as_str(), "org.bluez.Adapter1").await {
                                let _ = adapter_proxy.call::<_, _, ()>("StopDiscovery", &()).await;
                            }
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((TransportHandle::new(cmd_tx, "Linux BlueZ BLE"), evt_rx))
}

async fn start_le_discovery(conn: &Connection, adapter_path: &str) {
    if let Ok(adapter_proxy) = Proxy::new(conn, "org.bluez", adapter_path, "org.bluez.Adapter1").await {
        let mut filter: HashMap<&str, Value<'_>> = HashMap::new();
        filter.insert("Transport", Value::from("le"));
        filter.insert("DuplicateData", Value::from(true));
        filter.insert("UUIDs", Value::from(vec![RELAY0_SERVICE_UUID]));
        let _ = adapter_proxy.call::<_, _, ()>("SetDiscoveryFilter", &(filter,)).await;
        let _ = adapter_proxy.call::<_, _, ()>("StartDiscovery", &()).await;
    }
}

fn spawn_remote_notify_listener(
    conn: Connection,
    dev_path: String,
    char_path: String,
    rssi: i16,
    reassembler: Arc<Mutex<Reassembler>>,
    evt_tx: mpsc::Sender<TransportEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(proxy) =
            Proxy::new(&conn, "org.bluez", char_path.as_str(), "org.bluez.GattCharacteristic1").await
        else {
            return;
        };
        if let Err(err) = proxy.call::<_, _, ()>("StartNotify", &()).await {
            tracing::debug!("BlueZ StartNotify on {char_path} skipped/failed: {err}");
        }
        let mut stream = proxy.receive_property_changed::<Vec<u8>>("Value").await;
        while let Some(change) = stream.next().await {
            let Ok(chunk) = change.get().await else {
                continue;
            };
            if chunk.is_empty() {
                continue;
            }
            let assembled = {
                let mut r = reassembler.lock().await;
                r.push_raw(&dev_path, &chunk)
            };
            if let Ok(Some(full_bytes)) = assembled {
                if let Ok(packet) = WirePacket::from_bytes(&full_bytes) {
                    let _ = evt_tx
                        .send(TransportEvent::PacketReceived {
                            link_id: dev_path.clone(),
                            rssi,
                            packet,
                        })
                        .await;
                }
            }
        }
    })
}

async fn push_local_notification(
    conn: &Connection,
    char_value: &Arc<Mutex<Vec<u8>>>,
    bytes: &[u8],
    mtu_payload: usize,
) {
    let Ok(chunks) = ChunkFrame::split_payload(bytes, mtu_payload.max(CHUNK_HEADER_LEN + 9)) else {
        return;
    };
    let Ok(iface_ref) = conn
        .object_server()
        .interface::<_, Relay0GattCharacteristic>(GATT_CHAR_PATH)
        .await
    else {
        return;
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        *char_value.lock().await = chunk.encode();
        let _ = iface_ref
            .get()
            .await
            .value_changed(iface_ref.signal_context())
            .await;
        if idx + 1 < chunks.len() {
            sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn write_bytes_to_remote(
    conn: &Connection,
    char_path: &str,
    bytes: &[u8],
    mtu_payload: usize,
) {
    let safe_mtu = mtu_payload.clamp(CHUNK_HEADER_LEN + 9, 509);
    let Ok(chunks) = ChunkFrame::split_payload(bytes, safe_mtu) else {
        return;
    };
    let Ok(proxy) = Proxy::new(conn, "org.bluez", char_path, "org.bluez.GattCharacteristic1").await
    else {
        return;
    };

    let mut cmd_opts: HashMap<&str, Value<'_>> = HashMap::new();
    cmd_opts.insert("type", Value::from("command")); // WriteWithoutResponse

    let mut req_opts: HashMap<&str, Value<'_>> = HashMap::new();
    req_opts.insert("type", Value::from("request")); // Fallback WriteWithResponse

    for (idx, chunk) in chunks.iter().enumerate() {
        let data = chunk.encode();
        if let Err(err) = proxy.call::<_, _, ()>("WriteValue", &(data.clone(), &cmd_opts)).await {
            tracing::debug!("WriteWithoutResponse failed ({err}), retrying with WriteWithResponse");
            if let Err(err2) = proxy.call::<_, _, ()>("WriteValue", &(data, &req_opts)).await {
                tracing::debug!("BlueZ WriteValue to {char_path} failed: {err2}");
                break;
            }
        }
        if idx + 1 < chunks.len() {
            sleep(Duration::from_millis(4)).await;
        }
    }
}

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

async fn get_bluez_objects(conn: &Connection) -> Option<ManagedObjects> {
    let proxy = Proxy::new(conn, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager")
        .await
        .ok()?;
    proxy.call("GetManagedObjects", &()).await.ok()
}

async fn find_bluez_adapter(conn: &Connection) -> Option<String> {
    let objects = get_bluez_objects(conn).await?;
    objects
        .into_iter()
        .find(|(_, ifaces)| ifaces.contains_key("org.bluez.Adapter1"))
        .map(|(path, _)| path.as_str().to_string())
}

struct DiscoveredBluezPeer {
    dev_path: String,
    rssi: i16,
    connected: bool,
    char_path: Option<String>,
    mtu_payload: usize,
}

async fn scan_relay0_devices(conn: &Connection) -> Vec<DiscoveredBluezPeer> {
    let Some(objects) = get_bluez_objects(conn).await else {
        return Vec::new();
    };

    // Index any resolved Relay0 GATT characteristics by their device prefix, along with negotiated MTU.
    let mut chars_by_device: HashMap<String, (String, usize)> = HashMap::new();
    for (path, ifaces) in &objects {
        if let Some(props) = ifaces.get("org.bluez.GattCharacteristic1") {
            let uuid = props
                .get("UUID")
                .and_then(|v| v.downcast_ref::<zbus::zvariant::Str>().ok())
                .map(|s| s.as_str().to_string())
                .unwrap_or_default();
            if uuid.eq_ignore_ascii_case(RELAY0_DATA_CHAR_UUID) {
                let mtu_payload = props
                    .get("MTU")
                    .and_then(|v| v.downcast_ref::<u16>().ok())
                    .map(|m| (m as usize).saturating_sub(3).clamp(20, 509))
                    .unwrap_or(DEFAULT_BLE_MTU_PAYLOAD);
                let p = path.as_str();
                if let Some(idx) = p.find("/service") {
                    chars_by_device.insert(p[..idx].to_string(), (p.to_string(), mtu_payload));
                }
            }
        }
    }

    let mut result = Vec::new();
    for (path, ifaces) in &objects {
        let Some(dev_props) = ifaces.get("org.bluez.Device1") else {
            continue;
        };
        let has_service = dev_props
            .get("UUIDs")
            .and_then(|v| v.downcast_ref::<zbus::zvariant::Array>().ok())
            .map(|arr| {
                arr.iter().any(|item| {
                    item.downcast_ref::<zbus::zvariant::Str>()
                        .map(|s| s.as_str().eq_ignore_ascii_case(RELAY0_SERVICE_UUID))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if !has_service {
            continue;
        }

        let rssi = dev_props
            .get("RSSI")
            .and_then(|v| v.downcast_ref::<i16>().ok())
            .unwrap_or(-65);
        let connected = dev_props
            .get("Connected")
            .and_then(|v| v.downcast_ref::<bool>().ok())
            .unwrap_or(false);
        let dev_path = path.as_str().to_string();
        let (char_path, mtu_payload) = match chars_by_device.get(&dev_path) {
            Some((cp, mtu)) => (Some(cp.clone()), *mtu),
            None => (None, DEFAULT_BLE_MTU_PAYLOAD),
        };
        result.push(DiscoveredBluezPeer {
            dev_path,
            rssi,
            connected,
            char_path,
            mtu_payload,
        });
    }

    result
}
