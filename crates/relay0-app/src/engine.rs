use chrono::Utc;
use relay0_crypto::{
    safety_code, verify_delivery_ack, verify_hello, verify_nearby_message, LocalIdentity,
};
use relay0_protocol::{
    DeliveryStatus, DmPlaintext, PeerId, TypingTarget, WirePacket,
};
use relay0_storage::{
    dm_conversation_key, LocalProfile, Storage, StoredMessage, StoredPeer, NEARBY_CONVERSATION,
};
use relay0_transport::{
    start_transport, TransportEvent, TransportHandle, TransportMode,
};
use std::collections::HashMap;
use std::path::PathBuf;
use tokio::sync::mpsc;
use tokio::time::{interval, Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct PeerState {
    pub peer_id: PeerId,
    pub nickname: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub verified: bool,
    pub online: bool,
    pub rssi: Option<i16>,
    pub link_id: Option<String>,
    pub last_seen_ms: i64,
    pub queued_count: usize,
    pub safety_code: String,
}

#[derive(Debug, Clone)]
pub struct InitialSnapshot {
    pub profile_nickname: String,
    pub my_peer_id: PeerId,
    pub backend_name: String,
    pub peers: Vec<PeerState>,
    pub nearby_messages: Vec<StoredMessage>,
    pub dm_messages: HashMap<PeerId, Vec<StoredMessage>>,
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    Ready(InitialSnapshot),
    RadioState {
        active: bool,
        backend: String,
        detail: String,
    },
    PeerUpdated(PeerState),
    MessageAdded(StoredMessage),
    MessageStatusUpdated {
        conversation: String,
        msg_id: [u8; 16],
        status: DeliveryStatus,
        queued_count_for_peer: Option<(PeerId, usize)>,
    },
    TypingUpdated {
        sender_id: PeerId,
        sender_name: String,
        target: TypingTarget,
        is_typing: bool,
    },
    NicknameUpdated(String),
    Error(String),
}

#[derive(Debug)]
pub enum EngineCommand {
    SendNearby(String),
    SendDm { peer_id: PeerId, body: String },
    SetTyping { target: TypingTarget, is_typing: bool },
    SetNickname(String),
    ToggleVerified(PeerId),
    SetRadioEnabled(bool),
    #[allow(dead_code)]
    Shutdown,
}

#[derive(Debug, Clone)]
pub struct EngineHandle {
    tx: mpsc::UnboundedSender<EngineCommand>,
}

impl EngineHandle {
    pub fn send_nearby(&self, body: String) {
        let _ = self.tx.send(EngineCommand::SendNearby(body));
    }

    pub fn send_dm(&self, peer_id: PeerId, body: String) {
        let _ = self.tx.send(EngineCommand::SendDm { peer_id, body });
    }

    pub fn set_typing(&self, target: TypingTarget, is_typing: bool) {
        let _ = self
            .tx
            .send(EngineCommand::SetTyping { target, is_typing });
    }

    pub fn set_nickname(&self, nickname: String) {
        let _ = self.tx.send(EngineCommand::SetNickname(nickname));
    }

    pub fn toggle_verified(&self, peer_id: PeerId) {
        let _ = self.tx.send(EngineCommand::ToggleVerified(peer_id));
    }

    pub fn set_radio_enabled(&self, enabled: bool) {
        let _ = self.tx.send(EngineCommand::SetRadioEnabled(enabled));
    }

    #[allow(dead_code)]
    pub fn shutdown(&self) {
        let _ = self.tx.send(EngineCommand::Shutdown);
    }
}

/// Start the Relay0 background engine owning SQLite storage, cryptography, and BLE transport.
pub async fn spawn_engine(
    storage: Storage,
    db_path: PathBuf,
    profile: LocalProfile,
    transport_mode: TransportMode,
) -> anyhow::Result<(EngineHandle, mpsc::UnboundedReceiver<EngineEvent>)> {
    let local_node_tag = format!("r0-{}", profile.identity.peer_id().short());
    let (transport, transport_rx) = start_transport(transport_mode, local_node_tag).await?;

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel();

    tokio::spawn(run_engine_loop(
        storage,
        db_path,
        profile,
        transport,
        transport_rx,
        cmd_rx,
        evt_tx,
    ));

    Ok((EngineHandle { tx: cmd_tx }, evt_rx))
}

async fn run_engine_loop(
    storage: Storage,
    db_path: PathBuf,
    mut profile: LocalProfile,
    transport: TransportHandle,
    mut transport_rx: mpsc::Receiver<TransportEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
    evt_tx: mpsc::UnboundedSender<EngineEvent>,
) {
    let my_peer_id = profile.identity.peer_id();
    let my_ed_pub = profile.identity.ed25519_public_bytes();

    // Load persisted peers and history.
    let mut peers: HashMap<PeerId, PeerState> = HashMap::new();
    let mut dm_messages: HashMap<PeerId, Vec<StoredMessage>> = HashMap::new();
    let mut link_to_peer: HashMap<String, PeerId> = HashMap::new();

    if let Ok(stored_peers) = storage.list_peers() {
        for p in stored_peers {
            let queued_count = storage.count_outbox_for(p.peer_id).unwrap_or(0);
            let sc = safety_code(&my_ed_pub, &p.ed25519_pubkey);
            let history = storage
                .load_messages(&dm_conversation_key(p.peer_id), 200)
                .unwrap_or_default();
            dm_messages.insert(p.peer_id, history);
            peers.insert(
                p.peer_id,
                PeerState {
                    peer_id: p.peer_id,
                    nickname: p.nickname,
                    ed25519_pubkey: p.ed25519_pubkey,
                    x25519_pubkey: p.x25519_pubkey,
                    verified: p.verified,
                    online: false,
                    rssi: None,
                    link_id: None,
                    last_seen_ms: p.last_seen_ms,
                    queued_count,
                    safety_code: sc,
                },
            );
        }
    }

    let nearby_messages = storage
        .load_messages(NEARBY_CONVERSATION, 200)
        .unwrap_or_default();

    tracing::info!(
        "Relay0 engine ready: peer={} backend={} db={}",
        my_peer_id.short(),
        transport.backend_name(),
        db_path.display()
    );

    let _ = evt_tx.send(EngineEvent::Ready(InitialSnapshot {
        profile_nickname: profile.nickname.clone(),
        my_peer_id,
        backend_name: transport.backend_name().to_string(),
        peers: peers.values().cloned().collect(),
        nearby_messages,
        dm_messages,
    }));

    // Announce ourselves right away.
    let _ = transport
        .broadcast(profile.identity.create_hello(&profile.nickname))
        .await;

    let mut hello_ticker = interval(Duration::from_secs(5));
    let mut outbox_ticker = interval(Duration::from_secs(4));
    let mut radio_active = true;
    let mut last_outbox_flush: HashMap<PeerId, Instant> = HashMap::new();

    loop {
        tokio::select! {
            _ = hello_ticker.tick() => {
                if radio_active {
                    let _ = transport.broadcast(profile.identity.create_hello(&profile.nickname)).await;
                }
            }
            _ = outbox_ticker.tick() => {
                if radio_active {
                    let online_peers: Vec<(PeerId, String)> = peers
                        .values()
                        .filter_map(|p| if p.online { Some((p.peer_id, p.link_id.clone()?)) } else { None })
                        .collect();
                    for (pid, link_id) in online_peers {
                        flush_outbox_for_peer(&storage, &transport, &evt_tx, &mut peers, pid, &link_id).await;
                    }
                }
            }
            Some(t_evt) = transport_rx.recv() => {
                match t_evt {
                    TransportEvent::RadioStateChanged { active, backend, detail } => {
                        radio_active = active;
                        let _ = evt_tx.send(EngineEvent::RadioState { active, backend, detail });
                        if active {
                            let _ = transport.broadcast(profile.identity.create_hello(&profile.nickname)).await;
                        }
                    }
                    TransportEvent::PeerDiscovered { link_id, rssi } => {
                        // Greet the newly discovered BLE peer immediately with our signed Hello.
                        let _ = transport
                            .send_to_link(link_id.clone(), profile.identity.create_hello(&profile.nickname))
                            .await;
                        if let Some(&pid) = link_to_peer.get(&link_id) {
                            if let Some(p) = peers.get_mut(&pid) {
                                p.online = true;
                                p.rssi = Some(rssi);
                                p.link_id = Some(link_id.clone());
                                let _ = evt_tx.send(EngineEvent::PeerUpdated(p.clone()));
                            }
                            flush_outbox_for_peer(&storage, &transport, &evt_tx, &mut peers, pid, &link_id).await;
                        }
                    }
                    TransportEvent::PeerLost { link_id } => {
                        if let Some(pid) = link_to_peer.remove(&link_id) {
                            if let Some(p) = peers.get_mut(&pid) {
                                p.online = false;
                                p.rssi = None;
                                p.link_id = None;
                                let _ = evt_tx.send(EngineEvent::PeerUpdated(p.clone()));
                            }
                        }
                    }
                    TransportEvent::PacketReceived { link_id, rssi, packet } => {
                        handle_incoming_packet(
                            &storage,
                            &profile.identity,
                            &profile.nickname,
                            &transport,
                            &evt_tx,
                            &mut peers,
                            &mut link_to_peer,
                            &mut last_outbox_flush,
                            link_id,
                            rssi,
                            packet,
                        )
                        .await;
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    EngineCommand::SendNearby(body) => {
                        let trimmed = body.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let msg_id = *Uuid::new_v4().as_bytes();
                        let now = Utc::now().timestamp_millis();
                        let packet = profile.identity.create_nearby_message(
                            msg_id,
                            &profile.nickname,
                            now,
                            trimmed,
                        );
                        let stored = StoredMessage {
                            msg_id,
                            conversation: NEARBY_CONVERSATION.to_string(),
                            sender_id: my_peer_id,
                            sender_name: profile.nickname.clone(),
                            is_outgoing: true,
                            body: trimmed.to_string(),
                            timestamp_ms: now,
                            status: if radio_active { DeliveryStatus::Sent } else { DeliveryStatus::Queued },
                        };
                        if storage.insert_message(&stored).unwrap_or(false) {
                            let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
                        }
                        if radio_active {
                            let _ = transport.broadcast(packet).await;
                        }
                    }
                    EngineCommand::SendDm { peer_id, body } => {
                        let trimmed = body.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Some(peer_state) = peers.get(&peer_id).cloned() else {
                            let _ = evt_tx.send(EngineEvent::Error("Unknown peer key; wait for peer Hello".into()));
                            continue;
                        };
                        let msg_id = *Uuid::new_v4().as_bytes();
                        let now = Utc::now().timestamp_millis();
                        let plaintext = DmPlaintext {
                            timestamp_ms: now,
                            body: trimmed.to_string(),
                            reply_to: None,
                        };
                        let packet = match profile.identity.encrypt_dm(
                            peer_id,
                            &peer_state.x25519_pubkey,
                            msg_id,
                            &plaintext,
                        ) {
                            Ok(pkt) => pkt,
                            Err(err) => {
                                let _ = evt_tx.send(EngineEvent::Error(format!("Encryption failed: {err}")));
                                continue;
                            }
                        };
                        let wire_bytes = match packet.to_bytes() {
                            Ok(b) => b,
                            Err(err) => {
                                let _ = evt_tx.send(EngineEvent::Error(format!("Packet encode failed: {err}")));
                                continue;
                            }
                        };

                        let is_online = radio_active && peer_state.online && peer_state.link_id.is_some();
                        let initial_status = if is_online {
                            DeliveryStatus::Sent
                        } else {
                            DeliveryStatus::Queued
                        };
                        let stored = StoredMessage {
                            msg_id,
                            conversation: dm_conversation_key(peer_id),
                            sender_id: my_peer_id,
                            sender_name: profile.nickname.clone(),
                            is_outgoing: true,
                            body: trimmed.to_string(),
                            timestamp_ms: now,
                            status: initial_status,
                        };
                        let _ = storage.insert_message(&stored);
                        // Always enqueue in outbox until signed DeliveryAck is received!
                        let _ = storage.enqueue_outbox(msg_id, peer_id, &wire_bytes);
                        let q_count = storage.count_outbox_for(peer_id).unwrap_or(0);
                        if let Some(p) = peers.get_mut(&peer_id) {
                            p.queued_count = q_count;
                            let _ = evt_tx.send(EngineEvent::PeerUpdated(p.clone()));
                        }
                        let _ = evt_tx.send(EngineEvent::MessageAdded(stored));

                        if let Some(link_id) = peer_state.link_id.filter(|_| is_online) {
                            let _ = storage.mark_outbox_attempted(msg_id);
                            let _ = transport.send_to_link(link_id, packet).await;
                        }
                    }
                    EngineCommand::SetTyping { target, is_typing } => {
                        if !radio_active {
                            continue;
                        }
                        let pkt = WirePacket::TypingIndicator {
                            sender_id: my_peer_id,
                            target,
                            is_typing,
                        };
                        match target {
                            TypingTarget::Nearby => {
                                let _ = transport.broadcast(pkt).await;
                            }
                            TypingTarget::Direct(peer_id) => {
                                if let Some(link_id) = peers.get(&peer_id).and_then(|p| p.link_id.clone()) {
                                    let _ = transport.send_to_link(link_id, pkt).await;
                                }
                            }
                        }
                    }
                    EngineCommand::SetNickname(new_name) => {
                        let clean = new_name.trim().to_string();
                        if !clean.is_empty() {
                            profile.nickname = clean.clone();
                            let _ = storage.update_nickname(&clean);
                            let _ = evt_tx.send(EngineEvent::NicknameUpdated(clean.clone()));
                            if radio_active {
                                let _ = transport.broadcast(profile.identity.create_hello(&clean)).await;
                            }
                        }
                    }
                    EngineCommand::ToggleVerified(peer_id) => {
                        if let Some(p) = peers.get_mut(&peer_id) {
                            p.verified = !p.verified;
                            let _ = storage.set_peer_verified(peer_id, p.verified);
                            let _ = evt_tx.send(EngineEvent::PeerUpdated(p.clone()));
                        }
                    }
                    EngineCommand::SetRadioEnabled(enabled) => {
                        let _ = transport.set_radio_enabled(enabled).await;
                    }
                    EngineCommand::Shutdown => {
                        transport.shutdown().await;
                        break;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_packet(
    storage: &Storage,
    identity: &LocalIdentity,
    my_nickname: &str,
    transport: &TransportHandle,
    evt_tx: &mpsc::UnboundedSender<EngineEvent>,
    peers: &mut HashMap<PeerId, PeerState>,
    link_to_peer: &mut HashMap<String, PeerId>,
    last_outbox_flush: &mut HashMap<PeerId, Instant>,
    link_id: String,
    rssi: i16,
    packet: WirePacket,
) {
    let my_peer_id = identity.peer_id();
    let my_ed_pub = identity.ed25519_public_bytes();
    let now = Utc::now().timestamp_millis();

    match packet {
        WirePacket::Hello { .. } => {
            let Ok(verified) = verify_hello(&packet) else {
                tracing::warn!("Rejected Hello with invalid signature from {link_id}");
                return;
            };
            if verified.peer_id == my_peer_id {
                return;
            }
            let was_offline = peers
                .get(&verified.peer_id)
                .map(|p| !p.online)
                .unwrap_or(true);
            let existing_verified = peers
                .get(&verified.peer_id)
                .map(|p| p.verified && p.ed25519_pubkey == verified.ed25519_pubkey)
                .unwrap_or(false);

            let stored_peer = StoredPeer {
                peer_id: verified.peer_id,
                nickname: verified.nickname.clone(),
                ed25519_pubkey: verified.ed25519_pubkey,
                x25519_pubkey: verified.x25519_pubkey,
                verified: existing_verified,
                last_seen_ms: now,
            };
            let _ = storage.upsert_peer(&stored_peer);
            let q_count = storage.count_outbox_for(verified.peer_id).unwrap_or(0);
            let sc = safety_code(&my_ed_pub, &verified.ed25519_pubkey);

            let state = PeerState {
                peer_id: verified.peer_id,
                nickname: verified.nickname,
                ed25519_pubkey: verified.ed25519_pubkey,
                x25519_pubkey: verified.x25519_pubkey,
                verified: existing_verified,
                online: true,
                rssi: Some(rssi),
                link_id: Some(link_id.clone()),
                last_seen_ms: now,
                queued_count: q_count,
                safety_code: sc,
            };
            link_to_peer.insert(link_id.clone(), verified.peer_id);
            peers.insert(verified.peer_id, state.clone());
            let _ = evt_tx.send(EngineEvent::PeerUpdated(state));

            // If this peer just came online, greet them back and flush queued DMs!
            if was_offline {
                let _ = transport
                    .send_to_link(link_id.clone(), identity.create_hello(my_nickname))
                    .await;
            }
            let should_flush = last_outbox_flush
                .get(&verified.peer_id)
                .map(|t| t.elapsed() >= Duration::from_secs(2))
                .unwrap_or(true);
            if q_count > 0 && should_flush {
                last_outbox_flush.insert(verified.peer_id, Instant::now());
                flush_outbox_for_peer(storage, transport, evt_tx, peers, verified.peer_id, &link_id)
                    .await;
            }
        }
        WirePacket::NearbyMessage {
            msg_id,
            sender_id,
            ref sender_name,
            timestamp_ms,
            ref body,
            ..
        } => {
            if sender_id == my_peer_id {
                return;
            }
            if verify_nearby_message(&packet).is_err() {
                tracing::warn!("Dropped forged NearbyMessage from {link_id}");
                return;
            }
            let stored = StoredMessage {
                msg_id,
                conversation: NEARBY_CONVERSATION.to_string(),
                sender_id,
                sender_name: sender_name.clone(),
                is_outgoing: false,
                body: body.clone(),
                timestamp_ms,
                status: DeliveryStatus::Delivered,
            };
            if storage.insert_message(&stored).unwrap_or(false) {
                let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
            }
        }
        WirePacket::DirectMessage {
            msg_id,
            sender_id,
            recipient_id,
            ..
        } => {
            if recipient_id != my_peer_id {
                return;
            }
            let Some(sender_peer) = peers
                .get(&sender_id)
                .cloned()
                .or_else(|| {
                    storage.get_peer(sender_id).ok().flatten().map(|sp| PeerState {
                        peer_id: sp.peer_id,
                        nickname: sp.nickname,
                        ed25519_pubkey: sp.ed25519_pubkey,
                        x25519_pubkey: sp.x25519_pubkey,
                        verified: sp.verified,
                        online: true,
                        rssi: Some(rssi),
                        link_id: Some(link_id.clone()),
                        last_seen_ms: sp.last_seen_ms,
                        queued_count: storage.count_outbox_for(sp.peer_id).unwrap_or(0),
                        safety_code: safety_code(&my_ed_pub, &sp.ed25519_pubkey),
                    })
                })
            else {
                tracing::warn!("Received DM from unknown peer {sender_id}; requesting Hello");
                let _ = transport
                    .send_to_link(link_id, identity.create_hello(my_nickname))
                    .await;
                return;
            };

            let plaintext = match identity.decrypt_dm(&sender_peer.x25519_pubkey, &packet) {
                Ok(pt) => pt,
                Err(err) => {
                    tracing::warn!("Failed to decrypt DM from {}: {err}", sender_peer.nickname);
                    return;
                }
            };

            let stored = StoredMessage {
                msg_id,
                conversation: dm_conversation_key(sender_id),
                sender_id,
                sender_name: sender_peer.nickname.clone(),
                is_outgoing: false,
                body: plaintext.body,
                timestamp_ms: plaintext.timestamp_ms,
                status: DeliveryStatus::Delivered,
            };
            if storage.insert_message(&stored).unwrap_or(false) {
                let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
            }

            // Always send signed DeliveryAck (even if duplicate message, so sender clears outbox).
            let ack = identity.create_delivery_ack(msg_id, sender_id);
            let _ = transport.send_to_link(link_id, ack).await;
        }
        WirePacket::DeliveryAck {
            msg_id,
            sender_id,
            recipient_id,
            ..
        } => {
            if sender_id != my_peer_id {
                return;
            }
            let Some(peer_ed) = peers
                .get(&recipient_id)
                .map(|p| p.ed25519_pubkey)
                .or_else(|| {
                    storage
                        .get_peer(recipient_id)
                        .ok()
                        .flatten()
                        .map(|p| p.ed25519_pubkey)
                })
            else {
                return;
            };
            if verify_delivery_ack(&peer_ed, &packet).is_err() {
                tracing::warn!("Rejected invalid DeliveryAck from {recipient_id}");
                return;
            }
            let _ = storage.remove_outbox(msg_id);
            let _ = storage.update_message_status(msg_id, DeliveryStatus::Delivered);
            let q_count = storage.count_outbox_for(recipient_id).unwrap_or(0);
            if let Some(p) = peers.get_mut(&recipient_id) {
                p.queued_count = q_count;
                let _ = evt_tx.send(EngineEvent::PeerUpdated(p.clone()));
            }
            let _ = evt_tx.send(EngineEvent::MessageStatusUpdated {
                conversation: dm_conversation_key(recipient_id),
                msg_id,
                status: DeliveryStatus::Delivered,
                queued_count_for_peer: Some((recipient_id, q_count)),
            });
        }
        WirePacket::TypingIndicator {
            sender_id,
            target,
            is_typing,
        } => {
            if sender_id == my_peer_id {
                return;
            }
            let applies = match target {
                TypingTarget::Nearby => true,
                TypingTarget::Direct(target_peer) => target_peer == my_peer_id,
            };
            if applies {
                let sender_name = peers
                    .get(&sender_id)
                    .map(|p| p.nickname.clone())
                    .unwrap_or_else(|| sender_id.short());
                let _ = evt_tx.send(EngineEvent::TypingUpdated {
                    sender_id,
                    sender_name,
                    target,
                    is_typing,
                });
            }
        }
        WirePacket::FileChunk { .. } => {
            tracing::debug!("Ignoring reserved v2 FileChunk packet in v1 engine");
        }
    }
}

async fn flush_outbox_for_peer(
    storage: &Storage,
    transport: &TransportHandle,
    evt_tx: &mpsc::UnboundedSender<EngineEvent>,
    peers: &mut HashMap<PeerId, PeerState>,
    peer_id: PeerId,
    link_id: &str,
) {
    let Ok(items) = storage.pending_outbox_for(peer_id) else {
        return;
    };
    if items.is_empty() {
        return;
    }
    for item in items {
        let Ok(pkt) = WirePacket::from_bytes(&item.wire_bytes) else {
            let _ = storage.remove_outbox(item.msg_id);
            continue;
        };
        let _ = storage.mark_outbox_attempted(item.msg_id);
        let _ = storage.update_message_status(item.msg_id, DeliveryStatus::Sent);
        let _ = evt_tx.send(EngineEvent::MessageStatusUpdated {
            conversation: dm_conversation_key(peer_id),
            msg_id: item.msg_id,
            status: DeliveryStatus::Sent,
            queued_count_for_peer: None,
        });
        let _ = transport.send_to_link(link_id.to_string(), pkt).await;
    }
    if let Some(p) = peers.get_mut(&peer_id) {
        p.queued_count = storage.count_outbox_for(peer_id).unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay0_transport::mock::spawn_ephemeral_hub;
    use tokio::time::timeout;

    #[tokio::test]
    async fn full_e2e_nearby_and_out_of_range_dm_outbox_delivery() {
        let hub_addr = spawn_ephemeral_hub().await.unwrap().to_string();

        let db_a = Storage::open_in_memory().unwrap();
        let prof_a = db_a.create_profile("Alice").unwrap();
        let (alice, mut rx_a) = spawn_engine(
            db_a,
            PathBuf::from(":memory:"),
            prof_a.clone(),
            TransportMode::Mock {
                hub_addr: hub_addr.clone(),
            },
        )
        .await
        .unwrap();

        let db_b = Storage::open_in_memory().unwrap();
        let prof_b = db_b.create_profile("Bob").unwrap();
        let bob_id = prof_b.identity.peer_id();
        let (bob, mut rx_b) = spawn_engine(
            db_b,
            PathBuf::from(":memory:"),
            prof_b,
            TransportMode::Mock { hub_addr },
        )
        .await
        .unwrap();

        // 1. Wait until Alice sees Bob online.
        let mut alice_saw_bob = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let EngineEvent::PeerUpdated(p) = evt {
                    if p.peer_id == bob_id && p.online {
                        alice_saw_bob = true;
                        break;
                    }
                }
            }
        }
        assert!(alice_saw_bob, "Alice should discover Bob via signed Hello");

        // 2. Alice broadcasts to Nearby; Bob receives and verifies signature.
        alice.send_nearby("Hello Nearby from Alice!".into());
        let mut bob_got_nearby = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_b.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.conversation == NEARBY_CONVERSATION && m.body == "Hello Nearby from Alice!" {
                        bob_got_nearby = true;
                        break;
                    }
                }
            }
        }
        assert!(bob_got_nearby, "Bob should receive signed Nearby broadcast");

        // 3. Bob walks out of Bluetooth range (radio paused).
        bob.set_radio_enabled(false);
        let mut alice_saw_offline = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let EngineEvent::PeerUpdated(p) = evt {
                    if p.peer_id == bob_id && !p.online {
                        alice_saw_offline = true;
                        break;
                    }
                }
            }
        }
        assert!(alice_saw_offline, "Alice should see Bob go offline");

        // 4. Alice sends Bob an E2EE DM while Bob is out of range -> Queued!
        alice.send_dm(bob_id, "Secret message queued while offline".into());
        let mut queued_msg_id = None;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.body == "Secret message queued while offline" {
                        assert_eq!(m.status, DeliveryStatus::Queued);
                        queued_msg_id = Some(m.msg_id);
                        break;
                    }
                }
            }
        }
        let queued_msg_id = queued_msg_id.expect("Alice's DM should be queued");

        // 5. Bob walks back into range -> Alice auto-flushes outbox -> Bob decrypts -> Alice gets Delivered ACK!
        bob.set_radio_enabled(true);

        let mut bob_decrypted = false;
        for _ in 0..30 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(3), rx_b.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.body == "Secret message queued while offline" {
                        bob_decrypted = true;
                        break;
                    }
                }
            }
        }
        assert!(bob_decrypted, "Bob should decrypt queued E2EE DM on reconnect");

        let mut alice_got_delivered = false;
        for _ in 0..30 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(3), rx_a.recv()).await {
                if let EngineEvent::MessageStatusUpdated {
                    msg_id, status, ..
                } = evt
                {
                    if msg_id == queued_msg_id && status == DeliveryStatus::Delivered {
                        alice_got_delivered = true;
                        break;
                    }
                }
            }
        }
        assert!(
            alice_got_delivered,
            "Alice should receive verified DeliveryAck and flip status to Delivered"
        );

        alice.shutdown();
        bob.shutdown();
    }
}
