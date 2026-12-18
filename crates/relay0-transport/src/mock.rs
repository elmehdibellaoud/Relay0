use crate::{TransportCommand, TransportEvent, TransportHandle};
use relay0_protocol::{ChunkFrame, Reassembler, WirePacket, DEFAULT_BLE_MTU_PAYLOAD};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{sleep, Duration};

/// Frame types sent over the local virtual BLE radio bus.
///
/// Format: `[u32 big-endian payload_len][u8 kind][payload...]`
/// - `kind = 1`: Register node: `[node_tag_utf8]`
/// - `kind = 2`: Broadcast BLE chunk: `[sender_len: u16][sender_tag][chunk_bytes]`
/// - `kind = 3`: Unicast BLE chunk: `[sender_len: u16][sender_tag][target_len: u16][target_tag][chunk_bytes]`
/// - `kind = 4`: PeerJoined notice (hub -> client): `[peer_tag_utf8]`
/// - `kind = 5`: PeerLeft notice (hub -> client): `[peer_tag_utf8]`
const KIND_REGISTER: u8 = 1;
const KIND_BROADCAST_CHUNK: u8 = 2;
const KIND_UNICAST_CHUNK: u8 = 3;
const KIND_PEER_JOINED: u8 = 4;
const KIND_PEER_LEFT: u8 = 5;

struct HubPeer {
    tag: String,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

/// Spawn an ephemeral virtual BLE radio hub on an OS-assigned localhost port (handy for tests).
pub async fn spawn_ephemeral_hub() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(run_hub(listener));
    Ok(addr)
}

async fn try_spawn_hub_if_needed(hub_addr: &str) {
    if let Ok(listener) = TcpListener::bind(hub_addr).await {
        tracing::info!("Hosting local virtual BLE radio hub on {hub_addr}");
        tokio::spawn(run_hub(listener));
    }
}

async fn run_hub(listener: TcpListener) {
    let peers: Arc<Mutex<HashMap<u64, HubPeer>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut next_id: u64 = 1;

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let conn_id = next_id;
        next_id += 1;
        let peers_clone = Arc::clone(&peers);
        tokio::spawn(handle_hub_client(conn_id, stream, peers_clone));
    }
}

async fn handle_hub_client(
    conn_id: u64,
    stream: TcpStream,
    peers: Arc<Mutex<HashMap<u64, HubPeer>>>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let mut my_tag: Option<String> = None;

    while let Ok(Some((kind, payload))) = read_bus_frame(&mut reader).await {
        match kind {
            KIND_REGISTER => {
                let tag = String::from_utf8_lossy(&payload).to_string();
                my_tag = Some(tag.clone());

                let mut map = peers.lock().await;
                // Inform the newly joined node about existing peers, and existing peers about the new node.
                let join_notice = encode_bus_frame(KIND_PEER_JOINED, tag.as_bytes());
                for peer in map.values() {
                    let _ = peer.tx.send(join_notice.clone());
                    let existing = encode_bus_frame(KIND_PEER_JOINED, peer.tag.as_bytes());
                    let _ = out_tx.send(existing);
                }
                map.insert(
                    conn_id,
                    HubPeer {
                        tag,
                        tx: out_tx.clone(),
                    },
                );
            }
            KIND_BROADCAST_CHUNK => {
                let Some(sender_tag) = my_tag.as_ref() else {
                    continue;
                };
                let mut forwarded = Vec::with_capacity(2 + sender_tag.len() + payload.len());
                forwarded.extend_from_slice(&(sender_tag.len() as u16).to_be_bytes());
                forwarded.extend_from_slice(sender_tag.as_bytes());
                forwarded.extend_from_slice(&payload);
                let frame = encode_bus_frame(KIND_BROADCAST_CHUNK, &forwarded);

                let map = peers.lock().await;
                for (&id, peer) in map.iter() {
                    if id != conn_id {
                        let _ = peer.tx.send(frame.clone());
                    }
                }
            }
            KIND_UNICAST_CHUNK => {
                let Some(sender_tag) = my_tag.as_ref() else {
                    continue;
                };
                if payload.len() < 2 {
                    continue;
                }
                let target_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                if payload.len() < 2 + target_len {
                    continue;
                }
                let target_tag = String::from_utf8_lossy(&payload[2..2 + target_len]).to_string();
                let chunk_bytes = &payload[2 + target_len..];

                let mut forwarded = Vec::with_capacity(2 + sender_tag.len() + chunk_bytes.len());
                forwarded.extend_from_slice(&(sender_tag.len() as u16).to_be_bytes());
                forwarded.extend_from_slice(sender_tag.as_bytes());
                forwarded.extend_from_slice(chunk_bytes);
                let frame = encode_bus_frame(KIND_BROADCAST_CHUNK, &forwarded);

                let map = peers.lock().await;
                for (&id, peer) in map.iter() {
                    if id != conn_id && peer.tag == target_tag {
                        let _ = peer.tx.send(frame.clone());
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(tag) = my_tag {
        let mut map = peers.lock().await;
        map.remove(&conn_id);
        let left_notice = encode_bus_frame(KIND_PEER_LEFT, tag.as_bytes());
        for peer in map.values() {
            let _ = peer.tx.send(left_notice.clone());
        }
    }

    writer_task.abort();
}

pub async fn start_mock_transport(
    hub_addr: String,
    local_node_tag: String,
) -> (TransportHandle, mpsc::Receiver<TransportEvent>) {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<TransportCommand>(128);
    let (evt_tx, evt_rx) = mpsc::channel::<TransportEvent>(256);

    tokio::spawn(async move {
        let mut radio_enabled = true;
        let mut reassembler = Reassembler::new();
        let mut active_peers: Vec<String> = Vec::new();

        'outer: loop {
            if !radio_enabled {
                let _ = evt_tx
                    .send(TransportEvent::RadioStateChanged {
                        active: false,
                        backend: "Mock BLE".into(),
                        detail: "Simulated out-of-range (radio paused)".into(),
                    })
                    .await;
                for p in active_peers.drain(..) {
                    let _ = evt_tx.send(TransportEvent::PeerLost { link_id: p }).await;
                }

                // Wait until radio is re-enabled or shutdown.
                loop {
                    match cmd_rx.recv().await {
                        Some(TransportCommand::SetRadioEnabled(true)) => {
                            radio_enabled = true;
                            break;
                        }
                        Some(TransportCommand::Shutdown) | None => break 'outer,
                        _ => {}
                    }
                }
            }

            try_spawn_hub_if_needed(&hub_addr).await;

            let stream = match TcpStream::connect(&hub_addr).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = evt_tx
                        .send(TransportEvent::RadioStateChanged {
                            active: false,
                            backend: "Mock BLE".into(),
                            detail: format!("Connecting to virtual radio ({err})..."),
                        })
                        .await;
                    sleep(Duration::from_millis(400)).await;
                    continue;
                }
            };

            let (mut reader, mut writer) = stream.into_split();
            let reg = encode_bus_frame(KIND_REGISTER, local_node_tag.as_bytes());
            if writer.write_all(&reg).await.is_err() {
                sleep(Duration::from_millis(300)).await;
                continue;
            }

            let _ = evt_tx
                .send(TransportEvent::RadioStateChanged {
                    active: true,
                    backend: "Mock BLE".into(),
                    detail: format!("Virtual BLE radio active ({hub_addr}, MTU {DEFAULT_BLE_MTU_PAYLOAD}B)"),
                })
                .await;

            loop {
                tokio::select! {
                    bus_msg = read_bus_frame(&mut reader) => {
                        match bus_msg {
                            Ok(Some((KIND_PEER_JOINED, payload))) => {
                                let link_id = String::from_utf8_lossy(&payload).to_string();
                                if !active_peers.contains(&link_id) {
                                    active_peers.push(link_id.clone());
                                }
                                let _ = evt_tx.send(TransportEvent::PeerDiscovered {
                                    link_id,
                                    rssi: -52,
                                }).await;
                            }
                            Ok(Some((KIND_PEER_LEFT, payload))) => {
                                let link_id = String::from_utf8_lossy(&payload).to_string();
                                active_peers.retain(|p| p != &link_id);
                                let _ = evt_tx.send(TransportEvent::PeerLost { link_id }).await;
                            }
                            Ok(Some((KIND_BROADCAST_CHUNK, payload))) => {
                                if payload.len() < 2 {
                                    continue;
                                }
                                let sender_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                                if payload.len() < 2 + sender_len {
                                    continue;
                                }
                                let sender_tag = String::from_utf8_lossy(&payload[2..2 + sender_len]).to_string();
                                let raw_chunk = &payload[2 + sender_len..];
                                match reassembler.push_raw(&sender_tag, raw_chunk) {
                                    Ok(Some(full_bytes)) => {
                                        if let Ok(packet) = WirePacket::from_bytes(&full_bytes) {
                                            let _ = evt_tx.send(TransportEvent::PacketReceived {
                                                link_id: sender_tag,
                                                rssi: -52,
                                                packet,
                                            }).await;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        tracing::warn!("Dropped malformed BLE chunk from {sender_tag}: {err}");
                                    }
                                }
                            }
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => {
                                // Hub disconnected — drop peers and reconnect / re-elect hub.
                                for p in active_peers.drain(..) {
                                    let _ = evt_tx.send(TransportEvent::PeerLost { link_id: p }).await;
                                }
                                sleep(Duration::from_millis(250)).await;
                                break;
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(TransportCommand::Broadcast(packet)) => {
                                if let Ok(bytes) = packet.to_bytes() {
                                    if let Ok(chunks) = ChunkFrame::split_payload(&bytes, DEFAULT_BLE_MTU_PAYLOAD) {
                                        for chunk in chunks {
                                            let frame = encode_bus_frame(KIND_BROADCAST_CHUNK, &chunk.encode());
                                            if writer.write_all(&frame).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(TransportCommand::SendToLink { link_id, packet }) => {
                                if let Ok(bytes) = packet.to_bytes() {
                                    if let Ok(chunks) = ChunkFrame::split_payload(&bytes, DEFAULT_BLE_MTU_PAYLOAD) {
                                        for chunk in chunks {
                                            let encoded_chunk = chunk.encode();
                                            let mut body = Vec::with_capacity(2 + link_id.len() + encoded_chunk.len());
                                            body.extend_from_slice(&(link_id.len() as u16).to_be_bytes());
                                            body.extend_from_slice(link_id.as_bytes());
                                            body.extend_from_slice(&encoded_chunk);
                                            let frame = encode_bus_frame(KIND_UNICAST_CHUNK, &body);
                                            if writer.write_all(&frame).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(TransportCommand::SetRadioEnabled(enabled)) => {
                                radio_enabled = enabled;
                                if !enabled {
                                    break;
                                }
                            }
                            Some(TransportCommand::Shutdown) | None => {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
    });

    (TransportHandle::new(cmd_tx, "Mock BLE"), evt_rx)
}

fn encode_bus_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (1 + payload.len()) as u32;
    let mut out = Vec::with_capacity(4 + 1 + payload.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

async fn read_bus_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 1024 * 1024 {
        return Ok(None);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let kind = buf[0];
    Ok(Some((kind, buf[1..].to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay0_protocol::{PeerId, TypingTarget};

    #[tokio::test]
    async fn two_mock_nodes_discover_and_exchange_chunked_packets() {
        let addr = spawn_ephemeral_hub().await.unwrap();
        let hub = addr.to_string();

        let (h_a, mut rx_a) = start_mock_transport(hub.clone(), "node-a".into()).await;
        let (h_b, mut rx_b) = start_mock_transport(hub, "node-b".into()).await;

        // Wait until B discovers A
        let mut discovered = false;
        for _ in 0..10 {
            if let Ok(Some(evt)) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await {
                if let TransportEvent::PeerDiscovered { link_id, .. } = evt {
                    if link_id == "node-a" {
                        discovered = true;
                        break;
                    }
                }
            }
        }
        assert!(discovered, "node-b should discover node-a");

        // Send a large multi-chunk packet from A to B
        let big_body = "Relay0-BLE-Test-".repeat(40);
        let pkt = WirePacket::NearbyMessage {
            msg_id: [3u8; 16],
            sender_id: PeerId([1u8; 16]),
            sender_pubkey: [2u8; 32],
            sender_name: "Alice".into(),
            timestamp_ms: 12345,
            body: big_body.clone(),
            reply_to: None,
            signature: vec![0u8; 64],
        };
        h_a.broadcast(pkt.clone()).await.unwrap();

        let mut received = None;
        for _ in 0..10 {
            if let Ok(Some(evt)) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await {
                if let TransportEvent::PacketReceived { packet, .. } = evt {
                    received = Some(packet);
                    break;
                }
            }
        }
        assert_eq!(received, Some(pkt));

        // Unicast typing indicator back to A
        let typing = WirePacket::TypingIndicator {
            sender_id: PeerId([9u8; 16]),
            target: TypingTarget::Nearby,
            is_typing: true,
        };
        h_b.send_to_link("node-a".into(), typing.clone()).await.unwrap();

        let mut got_typing = false;
        for _ in 0..10 {
            if let Ok(Some(evt)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let TransportEvent::PacketReceived { packet, .. } = evt {
                    if packet == typing {
                        got_typing = true;
                        break;
                    }
                }
            }
        }
        assert!(got_typing);

        h_a.shutdown().await;
        h_b.shutdown().await;
    }
}
