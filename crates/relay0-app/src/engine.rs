use chrono::Utc;
use relay0_crypto::{
    decrypt_channel_message, decrypt_file_chunk, derive_channel_secrets, encrypt_file_chunk,
    safety_code, sha256_bytes, verify_delivery_ack, verify_file_decision, verify_hello,
    verify_nearby_message, FileOfferSpec, LocalIdentity,
};
use relay0_protocol::{
    DeliveryStatus, DmPlaintext, FileTarget, PeerId, RoomTag, TypingTarget, WirePacket,
    FILE_CHUNK_SIZE, MAX_FILE_BYTES,
};
use relay0_storage::{
    channel_conversation_key, default_downloads_dir, dm_conversation_key, LocalProfile, Storage,
    StoredChannel, StoredMessage, StoredPeer, NEARBY_CONVERSATION,
};
use relay0_transport::{start_transport, TransportEvent, TransportHandle, TransportMode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio::time::{interval, Duration, Instant};
use uuid::Uuid;

const FILE_WINDOW_SIZE: u32 = 4;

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
pub struct ChannelState {
    pub room_tag: RoomTag,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferStatus {
    WaitingAccept,
    PendingOffer,
    Transferring,
    Completed { saved_path: Option<PathBuf> },
    Declined,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct FileTransferView {
    pub transfer_id: [u8; 16],
    pub conversation: String,
    pub is_outgoing: bool,
    pub peer_name: String,
    pub filename: String,
    pub total_bytes: u64,
    pub total_chunks: u32,
    pub transferred_chunks: u32,
    pub status: FileTransferStatus,
}

#[derive(Debug, Clone)]
pub enum SendFileTarget {
    Nearby,
    Direct(PeerId),
    Channel(RoomTag),
}

#[derive(Debug, Clone)]
pub struct InitialSnapshot {
    pub profile_nickname: String,
    pub my_peer_id: PeerId,
    pub backend_name: String,
    pub peers: Vec<PeerState>,
    pub channels: Vec<ChannelState>,
    pub nearby_messages: Vec<StoredMessage>,
    pub dm_messages: HashMap<PeerId, Vec<StoredMessage>>,
    pub channel_messages: HashMap<RoomTag, Vec<StoredMessage>>,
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
    ChannelJoined {
        channel: ChannelState,
        messages: Vec<StoredMessage>,
    },
    ChannelLeft(RoomTag),
    MessageAdded(StoredMessage),
    MessageStatusUpdated {
        conversation: String,
        msg_id: [u8; 16],
        status: DeliveryStatus,
        queued_count_for_peer: Option<(PeerId, usize)>,
    },
    FileTransferUpdated(FileTransferView),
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
    SendNearby {
        body: String,
        reply_to: Option<[u8; 16]>,
    },
    SendDm {
        peer_id: PeerId,
        body: String,
        reply_to: Option<[u8; 16]>,
    },
    SendChannel {
        room_tag: RoomTag,
        body: String,
        reply_to: Option<[u8; 16]>,
    },
    JoinChannel {
        name: String,
        passphrase: String,
    },
    LeaveChannel(RoomTag),
    SendFile {
        target: SendFileTarget,
        path: PathBuf,
    },
    AcceptFile([u8; 16]),
    DeclineFile([u8; 16]),
    SetTyping {
        target: TypingTarget,
        is_typing: bool,
    },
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
    pub fn send_nearby(&self, body: String, reply_to: Option<[u8; 16]>) {
        let _ = self.tx.send(EngineCommand::SendNearby { body, reply_to });
    }

    pub fn send_dm(&self, peer_id: PeerId, body: String, reply_to: Option<[u8; 16]>) {
        let _ = self.tx.send(EngineCommand::SendDm {
            peer_id,
            body,
            reply_to,
        });
    }

    pub fn send_channel(&self, room_tag: RoomTag, body: String, reply_to: Option<[u8; 16]>) {
        let _ = self.tx.send(EngineCommand::SendChannel {
            room_tag,
            body,
            reply_to,
        });
    }

    pub fn join_channel(&self, name: String, passphrase: String) {
        let _ = self.tx.send(EngineCommand::JoinChannel { name, passphrase });
    }

    pub fn leave_channel(&self, room_tag: RoomTag) {
        let _ = self.tx.send(EngineCommand::LeaveChannel(room_tag));
    }

    pub fn send_file(&self, target: SendFileTarget, path: PathBuf) {
        let _ = self.tx.send(EngineCommand::SendFile { target, path });
    }

    pub fn accept_file(&self, transfer_id: [u8; 16]) {
        let _ = self.tx.send(EngineCommand::AcceptFile(transfer_id));
    }

    pub fn decline_file(&self, transfer_id: [u8; 16]) {
        let _ = self.tx.send(EngineCommand::DeclineFile(transfer_id));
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

struct OutgoingTransfer {
    transfer_id: [u8; 16],
    conversation: String,
    target: SendFileTarget,
    peer_name: String,
    filename: String,
    total_bytes: u64,
    total_chunks: u32,
    /// Pre-split (and pre-encrypted for Direct/Channel) chunks ready for transmission.
    wire_chunks: Vec<Vec<u8>>,
    target_link: Option<String>,
    acked_contiguous: u32,
    next_seq: u32,
    last_tx: Instant,
    status: FileTransferStatus,
}

impl OutgoingTransfer {
    fn to_view(&self) -> FileTransferView {
        FileTransferView {
            transfer_id: self.transfer_id,
            conversation: self.conversation.clone(),
            is_outgoing: true,
            peer_name: self.peer_name.clone(),
            filename: self.filename.clone(),
            total_bytes: self.total_bytes,
            total_chunks: self.total_chunks,
            transferred_chunks: self.acked_contiguous.max(self.next_seq.min(self.total_chunks)),
            status: self.status.clone(),
        }
    }
}

struct IncomingTransfer {
    transfer_id: [u8; 16],
    conversation: String,
    sender_id: PeerId,
    sender_name: String,
    sender_link_id: String,
    filename: String,
    total_bytes: u64,
    total_chunks: u32,
    expected_sha256: [u8; 32],
    enc_key: Option<[u8; 32]>,
    chunks: Vec<Option<Vec<u8>>>,
    received_count: u32,
    status: FileTransferStatus,
}

impl IncomingTransfer {
    fn highest_contiguous(&self) -> u32 {
        let mut n = 0u32;
        for slot in &self.chunks {
            if slot.is_some() {
                n += 1;
            } else {
                break;
            }
        }
        n
    }

    fn to_view(&self) -> FileTransferView {
        FileTransferView {
            transfer_id: self.transfer_id,
            conversation: self.conversation.clone(),
            is_outgoing: false,
            peer_name: self.sender_name.clone(),
            filename: self.filename.clone(),
            total_bytes: self.total_bytes,
            total_chunks: self.total_chunks,
            transferred_chunks: self.received_count,
            status: self.status.clone(),
        }
    }
}

/// Start the Relay0 background engine owning SQLite storage, cryptography, and BLE transport.
pub async fn spawn_engine(
    storage: Storage,
    db_path: PathBuf,
    profile: LocalProfile,
    transport_mode: TransportMode,
) -> anyhow::Result<(EngineHandle, mpsc::UnboundedReceiver<EngineEvent>)> {
    spawn_engine_with_downloads(
        storage,
        db_path,
        default_downloads_dir(),
        profile,
        transport_mode,
    )
    .await
}

pub async fn spawn_engine_with_downloads(
    storage: Storage,
    db_path: PathBuf,
    downloads_dir: PathBuf,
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
        downloads_dir,
        profile,
        transport,
        transport_rx,
        cmd_rx,
        evt_tx,
    ));

    Ok((EngineHandle { tx: cmd_tx }, evt_rx))
}

#[allow(clippy::too_many_arguments)]
async fn run_engine_loop(
    storage: Storage,
    db_path: PathBuf,
    downloads_dir: PathBuf,
    mut profile: LocalProfile,
    transport: TransportHandle,
    mut transport_rx: mpsc::Receiver<TransportEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
    evt_tx: mpsc::UnboundedSender<EngineEvent>,
) {
    let my_peer_id = profile.identity.peer_id();
    let my_ed_pub = profile.identity.ed25519_public_bytes();

    // Load persisted peers, channels, and history.
    let mut peers: HashMap<PeerId, PeerState> = HashMap::new();
    let mut dm_messages: HashMap<PeerId, Vec<StoredMessage>> = HashMap::new();
    let mut channels: HashMap<RoomTag, StoredChannel> = HashMap::new();
    let mut channel_messages: HashMap<RoomTag, Vec<StoredMessage>> = HashMap::new();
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

    if let Ok(stored_chans) = storage.list_channels() {
        for ch in stored_chans {
            let history = storage
                .load_messages(&channel_conversation_key(ch.room_tag), 200)
                .unwrap_or_default();
            channel_messages.insert(ch.room_tag, history);
            channels.insert(ch.room_tag, ch);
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

    let channel_states: Vec<ChannelState> = channels
        .values()
        .map(|c| ChannelState {
            room_tag: c.room_tag,
            name: c.name.clone(),
        })
        .collect();

    let _ = evt_tx.send(EngineEvent::Ready(InitialSnapshot {
        profile_nickname: profile.nickname.clone(),
        my_peer_id,
        backend_name: transport.backend_name().to_string(),
        peers: peers.values().cloned().collect(),
        channels: channel_states,
        nearby_messages,
        dm_messages,
        channel_messages,
    }));

    // Announce ourselves right away.
    let _ = transport
        .broadcast(profile.identity.create_hello(&profile.nickname))
        .await;

    let mut hello_ticker = interval(Duration::from_secs(5));
    let mut outbox_ticker = interval(Duration::from_secs(4));
    let mut file_retry_ticker = interval(Duration::from_secs(2));
    let mut radio_active = true;
    let mut last_outbox_flush: HashMap<PeerId, Instant> = HashMap::new();
    let mut outgoing_files: HashMap<[u8; 16], OutgoingTransfer> = HashMap::new();
    let mut incoming_files: HashMap<[u8; 16], IncomingTransfer> = HashMap::new();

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
            _ = file_retry_ticker.tick() => {
                if radio_active {
                    for tx in outgoing_files.values_mut() {
                        if tx.status == FileTransferStatus::Transferring
                            && tx.acked_contiguous < tx.total_chunks
                            && tx.last_tx.elapsed() >= Duration::from_secs(2)
                        {
                            // Retransmit unacknowledged window from `acked_contiguous`.
                            tx.next_seq = tx.acked_contiguous;
                            send_file_window(&transport, my_peer_id, tx).await;
                        }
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
                            &downloads_dir,
                            &profile.identity,
                            &profile.nickname,
                            &transport,
                            &evt_tx,
                            &mut peers,
                            &channels,
                            &mut link_to_peer,
                            &mut last_outbox_flush,
                            &mut outgoing_files,
                            &mut incoming_files,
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
                    EngineCommand::SendNearby { body, reply_to } => {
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
                            reply_to,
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
                            reply_to,
                        };
                        if storage.insert_message(&stored).unwrap_or(false) {
                            let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
                        }
                        if radio_active {
                            let _ = transport.broadcast(packet).await;
                        }
                    }
                    EngineCommand::SendDm { peer_id, body, reply_to } => {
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
                            reply_to,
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
                            reply_to,
                        };
                        let _ = storage.insert_message(&stored);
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
                    EngineCommand::SendChannel { room_tag, body, reply_to } => {
                        let trimmed = body.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Some(ch) = channels.get(&room_tag).cloned() else {
                            let _ = evt_tx.send(EngineEvent::Error("Not joined to that channel".into()));
                            continue;
                        };
                        let msg_id = *Uuid::new_v4().as_bytes();
                        let now = Utc::now().timestamp_millis();
                        let packet = match profile.identity.encrypt_channel_message(
                            ch.room_tag,
                            &ch.room_key,
                            msg_id,
                            &profile.nickname,
                            now,
                            trimmed,
                            reply_to,
                        ) {
                            Ok(pkt) => pkt,
                            Err(err) => {
                                let _ = evt_tx.send(EngineEvent::Error(format!("Channel encrypt failed: {err}")));
                                continue;
                            }
                        };
                        let stored = StoredMessage {
                            msg_id,
                            conversation: channel_conversation_key(ch.room_tag),
                            sender_id: my_peer_id,
                            sender_name: profile.nickname.clone(),
                            is_outgoing: true,
                            body: trimmed.to_string(),
                            timestamp_ms: now,
                            status: if radio_active { DeliveryStatus::Sent } else { DeliveryStatus::Queued },
                            reply_to,
                        };
                        if storage.insert_message(&stored).unwrap_or(false) {
                            let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
                        }
                        if radio_active {
                            let _ = transport.broadcast(packet).await;
                        }
                    }
                    EngineCommand::JoinChannel { name, passphrase } => {
                        let clean_name = name.trim().trim_start_matches('#').trim().to_string();
                        if clean_name.is_empty() || passphrase.is_empty() {
                            let _ = evt_tx.send(EngineEvent::Error("Channel name and passphrase are both required".into()));
                            continue;
                        }
                        let derived = tokio::task::spawn_blocking(move || {
                            derive_channel_secrets(&clean_name, &passphrase)
                        })
                        .await;
                        let secrets = match derived {
                            Ok(Ok(s)) => s,
                            _ => {
                                let _ = evt_tx.send(EngineEvent::Error("Failed to derive stealth channel key".into()));
                                continue;
                            }
                        };
                        let stored_ch = StoredChannel {
                            room_tag: secrets.room_tag,
                            name: secrets.normalized_name.clone(),
                            room_key: secrets.room_key,
                            created_at_ms: Utc::now().timestamp_millis(),
                        };
                        let _ = storage.upsert_channel(&stored_ch);
                        let history = storage
                            .load_messages(&channel_conversation_key(stored_ch.room_tag), 200)
                            .unwrap_or_default();
                        channels.insert(stored_ch.room_tag, stored_ch.clone());
                        let _ = evt_tx.send(EngineEvent::ChannelJoined {
                            channel: ChannelState {
                                room_tag: stored_ch.room_tag,
                                name: stored_ch.name,
                            },
                            messages: history,
                        });
                    }
                    EngineCommand::LeaveChannel(room_tag) => {
                        channels.remove(&room_tag);
                        let _ = storage.delete_channel(room_tag);
                        let _ = evt_tx.send(EngineEvent::ChannelLeft(room_tag));
                    }
                    EngineCommand::SendFile { target, path } => {
                        if !radio_active {
                            let _ = evt_tx.send(EngineEvent::Error("Radio is paused; resume radio to send files".into()));
                            continue;
                        }
                        handle_send_file(
                            &profile.identity,
                            &profile.nickname,
                            &transport,
                            &evt_tx,
                            &peers,
                            &channels,
                            &mut outgoing_files,
                            target,
                            path,
                        )
                        .await;
                    }
                    EngineCommand::AcceptFile(transfer_id) => {
                        if let Some(inc) = incoming_files.get_mut(&transfer_id) {
                            if inc.status == FileTransferStatus::PendingOffer {
                                inc.status = FileTransferStatus::Transferring;
                                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));
                                let decision = profile.identity.create_file_decision(
                                    transfer_id,
                                    inc.sender_id,
                                    true,
                                );
                                let _ = transport.send_to_link(inc.sender_link_id.clone(), decision).await;
                            }
                        }
                    }
                    EngineCommand::DeclineFile(transfer_id) => {
                        if let Some(inc) = incoming_files.get_mut(&transfer_id) {
                            if inc.status == FileTransferStatus::PendingOffer {
                                inc.status = FileTransferStatus::Declined;
                                inc.chunks.clear();
                                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));
                                let decision = profile.identity.create_file_decision(
                                    transfer_id,
                                    inc.sender_id,
                                    false,
                                );
                                let _ = transport.send_to_link(inc.sender_link_id.clone(), decision).await;
                            }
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
                            TypingTarget::Nearby | TypingTarget::Channel(_) => {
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
async fn handle_send_file(
    identity: &LocalIdentity,
    my_nickname: &str,
    transport: &TransportHandle,
    evt_tx: &mpsc::UnboundedSender<EngineEvent>,
    peers: &HashMap<PeerId, PeerState>,
    channels: &HashMap<RoomTag, StoredChannel>,
    outgoing_files: &mut HashMap<[u8; 16], OutgoingTransfer>,
    target: SendFileTarget,
    path: PathBuf,
) {
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            let _ = evt_tx.send(EngineEvent::Error("Only regular files can be sent".into()));
            return;
        }
        Err(err) => {
            let _ = evt_tx.send(EngineEvent::Error(format!(
                "Cannot read {}: {err}",
                path.display()
            )));
            return;
        }
    };

    let total_bytes = meta.len();
    if total_bytes > MAX_FILE_BYTES {
        let _ = evt_tx.send(EngineEvent::Error(format!(
            "File too large ({:.1} MB; max 5.0 MB over BLE)",
            total_bytes as f64 / (1024.0 * 1024.0)
        )));
        return;
    }

    let raw_data = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(err) => {
            let _ = evt_tx.send(EngineEvent::Error(format!("Read error: {err}")));
            return;
        }
    };

    let filename = sanitize_filename(
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin"),
    );
    let transfer_id = *Uuid::new_v4().as_bytes();
    let sha256 = sha256_bytes(&raw_data);
    let now = Utc::now().timestamp_millis();

    let plain_chunks: Vec<&[u8]> = if raw_data.is_empty() {
        vec![&[]]
    } else {
        raw_data.chunks(FILE_CHUNK_SIZE).collect()
    };
    let total_chunks = plain_chunks.len() as u32;

    let (conversation, peer_name, target_link, offer_pkt, enc_key_opt) = match &target {
        SendFileTarget::Nearby => {
            let Ok((pkt, key_opt)) = identity.create_file_offer(
                transfer_id,
                my_nickname,
                FileOfferSpec::Nearby,
                &filename,
                total_bytes,
                total_chunks,
                sha256,
                now,
            ) else {
                let _ = evt_tx.send(EngineEvent::Error("Failed to create file offer".into()));
                return;
            };
            (
                NEARBY_CONVERSATION.to_string(),
                "#nearby".to_string(),
                None,
                pkt,
                key_opt,
            )
        }
        SendFileTarget::Direct(peer_id) => {
            let Some(peer) = peers.get(peer_id) else {
                let _ = evt_tx.send(EngineEvent::Error("Unknown peer; wait for peer Hello".into()));
                return;
            };
            let Some(link_id) = peer.link_id.clone().filter(|_| peer.online) else {
                let _ = evt_tx.send(EngineEvent::Error(format!(
                    "{} is out of Bluetooth range (files require an active BLE link)",
                    peer.nickname
                )));
                return;
            };
            let Ok((pkt, key_opt)) = identity.create_file_offer(
                transfer_id,
                my_nickname,
                FileOfferSpec::Direct {
                    recipient_id: *peer_id,
                    recipient_x25519_pubkey: &peer.x25519_pubkey,
                },
                &filename,
                total_bytes,
                total_chunks,
                sha256,
                now,
            ) else {
                let _ = evt_tx.send(EngineEvent::Error("Failed to encrypt file offer".into()));
                return;
            };
            (
                dm_conversation_key(*peer_id),
                peer.nickname.clone(),
                Some(link_id),
                pkt,
                key_opt,
            )
        }
        SendFileTarget::Channel(room_tag) => {
            let Some(ch) = channels.get(room_tag) else {
                let _ = evt_tx.send(EngineEvent::Error("Not joined to that channel".into()));
                return;
            };
            let Ok((pkt, key_opt)) = identity.create_file_offer(
                transfer_id,
                my_nickname,
                FileOfferSpec::Channel {
                    room_tag: ch.room_tag,
                    room_key: &ch.room_key,
                },
                &filename,
                total_bytes,
                total_chunks,
                sha256,
                now,
            ) else {
                let _ = evt_tx.send(EngineEvent::Error("Failed to encrypt channel file offer".into()));
                return;
            };
            (
                channel_conversation_key(ch.room_tag),
                format!("#{}", ch.name),
                None,
                pkt,
                key_opt,
            )
        }
    };

    // Pre-encrypt chunks (or copy plaintext for Nearby).
    let mut wire_chunks = Vec::with_capacity(plain_chunks.len());
    for (seq, slice) in plain_chunks.into_iter().enumerate() {
        let data = match &enc_key_opt {
            Some(key) => match encrypt_file_chunk(key, &transfer_id, seq as u32, slice) {
                Ok(c) => c,
                Err(_) => {
                    let _ = evt_tx.send(EngineEvent::Error("File chunk encryption failed".into()));
                    return;
                }
            },
            None => slice.to_vec(),
        };
        wire_chunks.push(data);
    }

    let outgoing = OutgoingTransfer {
        transfer_id,
        conversation,
        target,
        peer_name,
        filename,
        total_bytes,
        total_chunks,
        wire_chunks,
        target_link: target_link.clone(),
        acked_contiguous: 0,
        next_seq: 0,
        last_tx: Instant::now(),
        status: FileTransferStatus::WaitingAccept,
    };
    let view = outgoing.to_view();
    outgoing_files.insert(transfer_id, outgoing);
    let _ = evt_tx.send(EngineEvent::FileTransferUpdated(view));

    if let Some(link) = target_link {
        let _ = transport.send_to_link(link, offer_pkt).await;
    } else {
        let _ = transport.broadcast(offer_pkt).await;
    }
}

async fn send_file_window(
    transport: &TransportHandle,
    my_peer_id: PeerId,
    tx: &mut OutgoingTransfer,
) {
    let window_end = (tx.acked_contiguous + FILE_WINDOW_SIZE).min(tx.total_chunks);
    while tx.next_seq < window_end {
        let seq = tx.next_seq;
        let data = tx.wire_chunks[seq as usize].clone();
        let pkt = WirePacket::FileChunk {
            transfer_id: tx.transfer_id,
            sender_id: my_peer_id,
            seq,
            total_chunks: tx.total_chunks,
            data,
        };
        if let Some(link) = &tx.target_link {
            let _ = transport.send_to_link(link.clone(), pkt).await;
        } else {
            let _ = transport.broadcast(pkt).await;
        }
        tx.next_seq += 1;
        tx.last_tx = Instant::now();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_packet(
    storage: &Storage,
    downloads_dir: &Path,
    identity: &LocalIdentity,
    my_nickname: &str,
    transport: &TransportHandle,
    evt_tx: &mpsc::UnboundedSender<EngineEvent>,
    peers: &mut HashMap<PeerId, PeerState>,
    channels: &HashMap<RoomTag, StoredChannel>,
    link_to_peer: &mut HashMap<String, PeerId>,
    last_outbox_flush: &mut HashMap<PeerId, Instant>,
    outgoing_files: &mut HashMap<[u8; 16], OutgoingTransfer>,
    incoming_files: &mut HashMap<[u8; 16], IncomingTransfer>,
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
            reply_to,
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
                reply_to,
            };
            if storage.insert_message(&stored).unwrap_or(false) {
                let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
            }
        }
        WirePacket::ChannelMessage {
            msg_id,
            room_tag,
            sender_id,
            ..
        } => {
            if sender_id == my_peer_id {
                return;
            }
            // Stealth rooms: silently ignore traffic for rooms we haven't joined.
            let Some(ch) = channels.get(&room_tag) else {
                return;
            };
            let Ok(inner) = decrypt_channel_message(&ch.room_key, &packet) else {
                tracing::warn!("Rejected invalid ChannelMessage for #{}", ch.name);
                return;
            };
            let stored = StoredMessage {
                msg_id,
                conversation: channel_conversation_key(room_tag),
                sender_id,
                sender_name: inner.sender_name,
                is_outgoing: false,
                body: inner.body,
                timestamp_ms: inner.timestamp_ms,
                status: DeliveryStatus::Delivered,
                reply_to: inner.reply_to,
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
            let Some(sender_peer) = peers.get(&sender_id).cloned().or_else(|| {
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
            }) else {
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
                reply_to: plaintext.reply_to,
            };
            if storage.insert_message(&stored).unwrap_or(false) {
                let _ = evt_tx.send(EngineEvent::MessageAdded(stored));
            }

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
                TypingTarget::Channel(tag) => channels.contains_key(&tag),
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
        WirePacket::FileOffer {
            transfer_id,
            sender_id,
            ref sender_name,
            ref target,
            total_bytes,
            total_chunks,
            sha256,
            ..
        } => {
            if sender_id == my_peer_id
                || total_bytes > MAX_FILE_BYTES
                || total_chunks == 0
                || incoming_files.contains_key(&transfer_id)
            {
                return;
            }

            let (conversation, sender_x25519, room_key) = match target {
                FileTarget::Nearby => (NEARBY_CONVERSATION.to_string(), None, None),
                FileTarget::Direct { recipient_id, .. } => {
                    if *recipient_id != my_peer_id {
                        return;
                    }
                    let sx = peers
                        .get(&sender_id)
                        .map(|p| p.x25519_pubkey)
                        .or_else(|| {
                            storage
                                .get_peer(sender_id)
                                .ok()
                                .flatten()
                                .map(|p| p.x25519_pubkey)
                        });
                    (dm_conversation_key(sender_id), sx, None)
                }
                FileTarget::Channel { room_tag } => {
                    let Some(ch) = channels.get(room_tag) else {
                        return;
                    };
                    (channel_conversation_key(*room_tag), None, Some(ch.room_key))
                }
            };

            let Ok((raw_filename, enc_key)) = identity.open_file_offer(
                &packet,
                sender_x25519.as_ref(),
                room_key.as_ref(),
            ) else {
                tracing::warn!("Rejected invalid/undecryptable FileOffer from {link_id}");
                return;
            };
            let filename = sanitize_filename(&raw_filename);

            let incoming = IncomingTransfer {
                transfer_id,
                conversation,
                sender_id,
                sender_name: sender_name.clone(),
                sender_link_id: link_id,
                filename,
                total_bytes,
                total_chunks,
                expected_sha256: sha256,
                enc_key,
                chunks: vec![None; total_chunks as usize],
                received_count: 0,
                status: FileTransferStatus::PendingOffer,
            };
            let view = incoming.to_view();
            incoming_files.insert(transfer_id, incoming);
            let _ = evt_tx.send(EngineEvent::FileTransferUpdated(view));
        }
        WirePacket::FileDecision {
            transfer_id,
            sender_id,
            responder_id,
            accepted,
            ..
        } => {
            if sender_id != my_peer_id {
                return;
            }
            let Some(responder_ed) = peers
                .get(&responder_id)
                .map(|p| p.ed25519_pubkey)
                .or_else(|| {
                    storage
                        .get_peer(responder_id)
                        .ok()
                        .flatten()
                        .map(|p| p.ed25519_pubkey)
                })
            else {
                return;
            };
            if verify_file_decision(&responder_ed, &packet).is_err() {
                tracing::warn!("Rejected forged FileDecision from {responder_id}");
                return;
            }
            let Some(tx) = outgoing_files.get_mut(&transfer_id) else {
                return;
            };
            if accepted {
                if matches!(tx.target, SendFileTarget::Nearby | SendFileTarget::Channel(_))
                    && tx.target_link.is_none()
                {
                    tx.target_link = Some(link_id);
                }
                tx.status = FileTransferStatus::Transferring;
                tx.next_seq = tx.acked_contiguous;
                send_file_window(transport, my_peer_id, tx).await;
                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(tx.to_view()));
            } else if matches!(tx.target, SendFileTarget::Direct(_)) {
                tx.status = FileTransferStatus::Declined;
                tx.wire_chunks.clear();
                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(tx.to_view()));
            }
        }
        WirePacket::FileChunk {
            transfer_id,
            sender_id,
            seq,
            total_chunks,
            data,
        } => {
            let Some(inc) = incoming_files.get_mut(&transfer_id) else {
                return;
            };
            if inc.sender_id != sender_id
                || inc.status != FileTransferStatus::Transferring
                || total_chunks != inc.total_chunks
                || seq >= inc.total_chunks
            {
                return;
            }

            let plain = match &inc.enc_key {
                Some(key) => match decrypt_file_chunk(key, &transfer_id, seq, &data) {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::warn!("Dropped corrupted/forged FileChunk {seq}");
                        return;
                    }
                },
                None => data,
            };

            let idx = seq as usize;
            if inc.chunks[idx].is_none() {
                inc.chunks[idx] = Some(plain);
                inc.received_count += 1;
            }

            let contig = inc.highest_contiguous();
            let completed = inc.received_count == inc.total_chunks;

            if completed {
                let mut full = Vec::with_capacity(inc.total_bytes as usize);
                for part in inc.chunks.drain(..) {
                    if let Some(b) = part {
                        full.extend_from_slice(&b);
                    }
                }
                if sha256_bytes(&full) != inc.expected_sha256 {
                    inc.status = FileTransferStatus::Failed("SHA-256 checksum mismatch".into());
                    let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));
                    return;
                }
                match save_unique_file(downloads_dir, &inc.filename, &full) {
                    Ok(saved_path) => {
                        inc.status = FileTransferStatus::Completed {
                            saved_path: Some(saved_path.clone()),
                        };
                        let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));

                        let notice = StoredMessage {
                            msg_id: transfer_id,
                            conversation: inc.conversation.clone(),
                            sender_id: inc.sender_id,
                            sender_name: inc.sender_name.clone(),
                            is_outgoing: false,
                            body: format!(
                                "[file] {} ({}) saved -> {}",
                                inc.filename,
                                format_bytes(inc.total_bytes),
                                saved_path.display()
                            ),
                            timestamp_ms: now,
                            status: DeliveryStatus::Delivered,
                            reply_to: None,
                        };
                        if storage.insert_message(&notice).unwrap_or(false) {
                            let _ = evt_tx.send(EngineEvent::MessageAdded(notice));
                        }
                    }
                    Err(err) => {
                        inc.status = FileTransferStatus::Failed(format!("Save failed: {err}"));
                        let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));
                        return;
                    }
                }
            } else {
                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(inc.to_view()));
            }

            if completed || contig % FILE_WINDOW_SIZE == 0 || contig == inc.total_chunks {
                let ack = WirePacket::FileChunkAck {
                    transfer_id,
                    responder_id: my_peer_id,
                    received_contiguous: contig,
                    completed,
                };
                let _ = transport.send_to_link(inc.sender_link_id.clone(), ack).await;
            }
        }
        WirePacket::FileChunkAck {
            transfer_id,
            received_contiguous,
            completed,
            ..
        } => {
            let Some(tx) = outgoing_files.get_mut(&transfer_id) else {
                return;
            };
            if tx.status != FileTransferStatus::Transferring {
                return;
            }
            tx.acked_contiguous = tx.acked_contiguous.max(received_contiguous.min(tx.total_chunks));
            if completed || tx.acked_contiguous >= tx.total_chunks {
                tx.acked_contiguous = tx.total_chunks;
                tx.status = FileTransferStatus::Completed { saved_path: None };
                tx.wire_chunks.clear();
                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(tx.to_view()));

                let notice = StoredMessage {
                    msg_id: transfer_id,
                    conversation: tx.conversation.clone(),
                    sender_id: my_peer_id,
                    sender_name: my_nickname.to_string(),
                    is_outgoing: true,
                    body: format!(
                        "[file] sent {} ({})",
                        tx.filename,
                        format_bytes(tx.total_bytes)
                    ),
                    timestamp_ms: now,
                    status: DeliveryStatus::Delivered,
                    reply_to: None,
                };
                if storage.insert_message(&notice).unwrap_or(false) {
                    let _ = evt_tx.send(EngineEvent::MessageAdded(notice));
                }
            } else {
                send_file_window(transport, my_peer_id, tx).await;
                let _ = evt_tx.send(EngineEvent::FileTransferUpdated(tx.to_view()));
            }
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

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

fn save_unique_file(dir: &Path, filename: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let mut candidate = dir.join(filename);
    if candidate.exists() {
        let stem = Path::new(filename)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let ext = Path::new(filename).extension().and_then(|e| e.to_str());
        for i in 1u32..10_000 {
            let numbered = match ext {
                Some(e) => format!("{stem} ({i}).{e}"),
                None => format!("{stem} ({i})"),
            };
            let next = dir.join(numbered);
            if !next.exists() {
                candidate = next;
                break;
            }
        }
    }
    std::fs::write(&candidate, bytes)?;
    Ok(candidate)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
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
        let (alice, mut rx_a) = spawn_engine_with_downloads(
            db_a,
            PathBuf::from(":memory:"),
            std::env::temp_dir().join("relay0-test-a"),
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
        let (bob, mut rx_b) = spawn_engine_with_downloads(
            db_b,
            PathBuf::from(":memory:"),
            std::env::temp_dir().join("relay0-test-b"),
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

        // 2. Alice broadcasts to Nearby; Bob receives and replies to it.
        alice.send_nearby("Hello Nearby from Alice!".into(), None);
        let mut nearby_msg_id = None;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_b.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.conversation == NEARBY_CONVERSATION && m.body == "Hello Nearby from Alice!" {
                        nearby_msg_id = Some(m.msg_id);
                        break;
                    }
                }
            }
        }
        let parent_id = nearby_msg_id.expect("Bob should receive signed Nearby broadcast");

        bob.send_nearby("Replying to you!".into(), Some(parent_id));
        let mut alice_got_reply = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.body == "Replying to you!" && m.reply_to == Some(parent_id) {
                        alice_got_reply = true;
                        break;
                    }
                }
            }
        }
        assert!(alice_got_reply, "Alice should receive Bob's quoted reply in #nearby");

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
        alice.send_dm(bob_id, "Secret message queued while offline".into(), None);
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

    #[tokio::test]
    async fn full_e2e_stealth_channel_and_encrypted_ble_file_transfer() {
        let hub_addr = spawn_ephemeral_hub().await.unwrap().to_string();
        let test_dir = std::env::temp_dir().join(format!("relay0-v02-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&test_dir).unwrap();
        let src_file = test_dir.join("notes.txt");
        let file_bytes: Vec<u8> = (0..42_000).map(|i| ((i * 31) % 251) as u8).collect();
        std::fs::write(&src_file, &file_bytes).unwrap();
        let bob_dl = test_dir.join("bob-downloads");

        let db_a = Storage::open_in_memory().unwrap();
        let prof_a = db_a.create_profile("Alice").unwrap();
        let (alice, mut rx_a) = spawn_engine_with_downloads(
            db_a,
            PathBuf::from(":memory:"),
            test_dir.join("alice-downloads"),
            prof_a,
            TransportMode::Mock {
                hub_addr: hub_addr.clone(),
            },
        )
        .await
        .unwrap();

        let db_b = Storage::open_in_memory().unwrap();
        let prof_b = db_b.create_profile("Bob").unwrap();
        let bob_id = prof_b.identity.peer_id();
        let (bob, mut rx_b) = spawn_engine_with_downloads(
            db_b,
            PathBuf::from(":memory:"),
            bob_dl.clone(),
            prof_b,
            TransportMode::Mock { hub_addr },
        )
        .await
        .unwrap();

        // Wait for peer discovery
        let mut discovered = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let EngineEvent::PeerUpdated(p) = evt {
                    if p.peer_id == bob_id && p.online {
                        discovered = true;
                        break;
                    }
                }
            }
        }
        assert!(discovered);

        // Both join the same stealth channel with passphrase
        alice.join_channel("#ops-room".into(), "top-secret-42".into());
        bob.join_channel("ops-room".into(), "top-secret-42".into());

        let mut alice_tag = None;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(3), rx_a.recv()).await {
                if let EngineEvent::ChannelJoined { channel, .. } = evt {
                    alice_tag = Some(channel.room_tag);
                    break;
                }
            }
        }
        let room_tag = alice_tag.expect("Alice joined stealth channel");

        let mut bob_joined = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(3), rx_b.recv()).await {
                if let EngineEvent::ChannelJoined { channel, .. } = evt {
                    assert_eq!(channel.room_tag, room_tag);
                    bob_joined = true;
                    break;
                }
            }
        }
        assert!(bob_joined);

        // Alice sends an encrypted stealth channel message; Bob receives it
        alice.send_channel(room_tag, "Stealth room check!".into(), None);
        let mut bob_got_chan = false;
        for _ in 0..20 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(2), rx_b.recv()).await {
                if let EngineEvent::MessageAdded(m) = evt {
                    if m.body == "Stealth room check!" {
                        bob_got_chan = true;
                        break;
                    }
                }
            }
        }
        assert!(bob_got_chan, "Bob should decrypt stealth channel message");

        // Alice sends a 42 KB encrypted file to Bob via DM -> Bob accepts -> saved & verified!
        alice.send_file(SendFileTarget::Direct(bob_id), src_file.clone());

        let mut offered_tid = None;
        for _ in 0..30 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(3), rx_b.recv()).await {
                if let EngineEvent::FileTransferUpdated(view) = evt {
                    if view.status == FileTransferStatus::PendingOffer && view.filename == "notes.txt" {
                        offered_tid = Some(view.transfer_id);
                        break;
                    }
                }
            }
        }
        let tid = offered_tid.expect("Bob should receive encrypted FileOffer");
        bob.accept_file(tid);

        let mut saved_path = None;
        for _ in 0..60 {
            if let Ok(Some(evt)) = timeout(Duration::from_secs(4), rx_b.recv()).await {
                if let EngineEvent::FileTransferUpdated(view) = evt {
                    if view.transfer_id == tid {
                        if let FileTransferStatus::Completed { saved_path: Some(p) } = view.status {
                            saved_path = Some(p);
                            break;
                        }
                    }
                }
            }
        }
        let saved = saved_path.expect("Bob should finish receiving and saving file");
        assert_eq!(std::fs::read(&saved).unwrap(), file_bytes);

        let _ = std::fs::remove_dir_all(&test_dir);
        alice.shutdown();
        bob.shutdown();
    }
}
