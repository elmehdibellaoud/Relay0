use crate::engine::{
    format_bytes, spawn_engine, ChannelState, EngineEvent, EngineHandle, FileTransferStatus,
    FileTransferView, PeerState, SendFileTarget,
};
use crate::theme::{
    box_style, palette, tui_bare_input_style, tui_cmd_button, tui_input_style, tui_row_button,
    ColorMode, Palette,
};
use chrono::{Local, TimeZone};
use iced::alignment::Vertical;
use iced::futures::SinkExt;
use iced::widget::{
    button, column, container, horizontal_rule, horizontal_space, row, scrollable, text,
    text_input, Space,
};
use iced::{Alignment, Element, Length, Subscription, Task, Theme};
use relay0_protocol::{DeliveryStatus, PeerId, RoomTag, TypingTarget};
use relay0_storage::{
    channel_conversation_key, dm_conversation_key, LocalProfile, Storage, StoredMessage,
    NEARBY_CONVERSATION,
};
use relay0_transport::TransportMode;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MESSAGES_SCROLL_ID: &str = "relay0-messages-scroll";

#[derive(Debug, Clone)]
pub struct BootConfig {
    pub profile_arg: Option<String>,
    pub nickname_override: Option<String>,
    pub transport_mode: TransportMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveRoom {
    Nearby,
    Channel(RoomTag),
    Direct(PeerId),
}

#[derive(Debug, Clone)]
pub struct ReplyDraft {
    pub msg_id: [u8; 16],
    pub sender_name: String,
    pub snippet: String,
}

pub(crate) struct BootEngineRequest {
    storage: Storage,
    db_path: PathBuf,
    profile: LocalProfile,
    mode: TransportMode,
}

#[derive(Debug, Clone)]
pub enum Message {
    WorkerReady(tokio::sync::mpsc::UnboundedSender<BootEngineRequest>),
    EngineStarted(EngineHandle),
    Engine(EngineEvent),

    // Onboarding
    OnboardingNameChanged(String),
    OnboardingSubmit,

    // Navigation & Chat
    SelectRoom(ActiveRoom),
    ComposerChanged(String),
    SendMessage,
    Tick,

    // Replies
    StartReply {
        msg_id: [u8; 16],
        sender_name: String,
        body: String,
    },
    CancelReply,

    // Stealth Channels
    ToggleJoinChannelPanel,
    JoinChannelNameChanged(String),
    JoinChannelPassChanged(String),
    SubmitJoinChannel,
    LeaveChannel(RoomTag),

    // File Transfers
    OpenFilePicker,
    FilePicked(Option<PathBuf>),
    FileHoverChanged(bool),
    FileDropped(PathBuf),
    AcceptFile([u8; 16]),
    DeclineFile([u8; 16]),
    DismissFile([u8; 16]),

    // Controls
    ToggleTheme,
    ToggleRadio,
    ToggleVerifyPanel,
    TogglePeerVerified(PeerId),
    StartEditNickname,
    EditNicknameChanged(String),
    SaveNickname,
    CancelEditNickname,
    DismissBanner,
}

enum Screen {
    Loading,
    Onboarding {
        nickname_input: String,
        error: Option<String>,
    },
    Main,
}

pub struct Relay0App {
    boot: BootConfig,
    screen: Screen,
    color_mode: ColorMode,

    worker_tx: Option<tokio::sync::mpsc::UnboundedSender<BootEngineRequest>>,
    pending_boot: Option<BootEngineRequest>,
    engine: Option<EngineHandle>,

    // Identity & Radio
    my_nickname: String,
    my_peer_id: Option<PeerId>,
    editing_nickname: Option<String>,
    radio_active: bool,
    radio_backend: String,
    radio_detail: String,
    status_banner: Option<String>,

    // Rooms, Peers, Channels & Messages
    active_room: ActiveRoom,
    peers: HashMap<PeerId, PeerState>,
    channels: HashMap<RoomTag, ChannelState>,
    nearby_messages: Vec<StoredMessage>,
    dm_messages: HashMap<PeerId, Vec<StoredMessage>>,
    channel_messages: HashMap<RoomTag, Vec<StoredMessage>>,
    unread_nearby: usize,
    unread_dm: HashMap<PeerId, usize>,
    unread_channel: HashMap<RoomTag, usize>,

    // Join Stealth Channel form
    show_join_channel: bool,
    join_channel_name: String,
    join_channel_pass: String,

    // File transfers & drag-drop state
    file_transfers: HashMap<[u8; 16], FileTransferView>,
    file_transfer_order: Vec<[u8; 16]>,
    file_hovered: bool,

    // Replies
    replying_to: Option<ReplyDraft>,

    // Typing indicators: (conversation_key, sender_id) -> (sender_name, expires_at)
    typing_map: HashMap<(String, PeerId), (String, Instant)>,
    last_local_typing_sent: Option<Instant>,

    // Composer & Verify Drawer
    composer: String,
    show_verify_panel: bool,
}

impl Relay0App {
    pub fn new(boot: BootConfig) -> (Self, Task<Message>) {
        let mut app = Self {
            boot: boot.clone(),
            screen: Screen::Loading,
            color_mode: ColorMode::Dark,
            worker_tx: None,
            pending_boot: None,
            engine: None,
            my_nickname: String::new(),
            my_peer_id: None,
            editing_nickname: None,
            radio_active: false,
            radio_backend: "INIT".into(),
            radio_detail: "initializing transport...".into(),
            status_banner: None,
            active_room: ActiveRoom::Nearby,
            peers: HashMap::new(),
            channels: HashMap::new(),
            nearby_messages: Vec::new(),
            dm_messages: HashMap::new(),
            channel_messages: HashMap::new(),
            unread_nearby: 0,
            unread_dm: HashMap::new(),
            unread_channel: HashMap::new(),
            show_join_channel: false,
            join_channel_name: String::new(),
            join_channel_pass: String::new(),
            file_transfers: HashMap::new(),
            file_transfer_order: Vec::new(),
            file_hovered: false,
            replying_to: None,
            typing_map: HashMap::new(),
            last_local_typing_sent: None,
            composer: String::new(),
            show_verify_panel: false,
        };

        match Storage::open_for_profile(boot.profile_arg.as_deref()) {
            Ok((storage, db_path)) => match storage.load_profile() {
                Ok(Some(mut profile)) => {
                    if let Some(override_name) = boot.nickname_override.as_deref() {
                        let clean = override_name.trim();
                        if !clean.is_empty() && clean != profile.nickname {
                            let _ = storage.update_nickname(clean);
                            profile.nickname = clean.to_string();
                        }
                    }
                    app.my_nickname = profile.nickname.clone();
                    app.my_peer_id = Some(profile.identity.peer_id());
                    app.screen = Screen::Main;
                    app.pending_boot = Some(BootEngineRequest {
                        storage,
                        db_path,
                        profile,
                        mode: boot.transport_mode,
                    });
                }
                Ok(None) => {
                    if let Some(name) = boot
                        .nickname_override
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        match storage.create_profile(name.trim()) {
                            Ok(profile) => {
                                app.my_nickname = profile.nickname.clone();
                                app.my_peer_id = Some(profile.identity.peer_id());
                                app.screen = Screen::Main;
                                app.pending_boot = Some(BootEngineRequest {
                                    storage,
                                    db_path,
                                    profile,
                                    mode: boot.transport_mode,
                                });
                            }
                            Err(err) => {
                                app.screen = Screen::Onboarding {
                                    nickname_input: name.to_string(),
                                    error: Some(format!("profile init error: {err}")),
                                };
                            }
                        }
                    } else {
                        let default_name = boot.profile_arg.unwrap_or_default();
                        app.screen = Screen::Onboarding {
                            nickname_input: default_name,
                            error: None,
                        };
                    }
                }
                Err(err) => {
                    app.screen = Screen::Onboarding {
                        nickname_input: String::new(),
                        error: Some(format!("database read error: {err}")),
                    };
                }
            },
            Err(err) => {
                app.screen = Screen::Onboarding {
                    nickname_input: String::new(),
                    error: Some(format!("storage open error: {err}")),
                };
            }
        }

        (app, Task::none())
    }

    pub fn title(&self) -> String {
        if self.my_nickname.is_empty() {
            "relay0".into()
        } else {
            format!("relay0 :: {}", self.my_nickname)
        }
    }

    pub fn theme(&self) -> Theme {
        match self.color_mode {
            ColorMode::Dark => Theme::Dark,
            ColorMode::Light => Theme::Light,
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let window_events = iced::event::listen_with(|event, _status, _id| match event {
            iced::Event::Window(iced::window::Event::FileHovered(_)) => {
                Some(Message::FileHoverChanged(true))
            }
            iced::Event::Window(iced::window::Event::FilesHoveredLeft) => {
                Some(Message::FileHoverChanged(false))
            }
            iced::Event::Window(iced::window::Event::FileDropped(path)) => {
                Some(Message::FileDropped(path))
            }
            _ => None,
        });

        Subscription::batch([
            Subscription::run(engine_worker_stream),
            iced::time::every(Duration::from_millis(600)).map(|_| Message::Tick),
            window_events,
        ])
    }

    fn current_file_target(&self) -> SendFileTarget {
        match self.active_room {
            ActiveRoom::Nearby => SendFileTarget::Nearby,
            ActiveRoom::Channel(tag) => SendFileTarget::Channel(tag),
            ActiveRoom::Direct(pid) => SendFileTarget::Direct(pid),
        }
    }

    fn active_conversation_key(&self) -> String {
        match self.active_room {
            ActiveRoom::Nearby => NEARBY_CONVERSATION.to_string(),
            ActiveRoom::Channel(tag) => channel_conversation_key(tag),
            ActiveRoom::Direct(pid) => dm_conversation_key(pid),
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::WorkerReady(tx) => {
                if let Some(req) = self.pending_boot.take() {
                    let _ = tx.send(req);
                }
                self.worker_tx = Some(tx);
                Task::none()
            }
            Message::EngineStarted(handle) => {
                self.engine = Some(handle);
                Task::none()
            }
            Message::OnboardingNameChanged(name) => {
                if let Screen::Onboarding {
                    ref mut nickname_input,
                    ref mut error,
                } = self.screen
                {
                    *nickname_input = name;
                    *error = None;
                }
                Task::none()
            }
            Message::OnboardingSubmit => {
                let candidate = match &self.screen {
                    Screen::Onboarding { nickname_input, .. } => nickname_input.trim().to_string(),
                    _ => return Task::none(),
                };
                if candidate.is_empty() {
                    if let Screen::Onboarding { ref mut error, .. } = self.screen {
                        *error = Some("error: nickname cannot be empty".into());
                    }
                    return Task::none();
                }

                match Storage::open_for_profile(self.boot.profile_arg.as_deref())
                    .and_then(|(s, p)| s.create_profile(&candidate).map(|prof| (s, p, prof)))
                {
                    Ok((storage, db_path, profile)) => {
                        self.my_nickname = profile.nickname.clone();
                        self.my_peer_id = Some(profile.identity.peer_id());
                        self.screen = Screen::Main;
                        let req = BootEngineRequest {
                            storage,
                            db_path,
                            profile,
                            mode: self.boot.transport_mode.clone(),
                        };
                        if let Some(tx) = &self.worker_tx {
                            let _ = tx.send(req);
                        } else {
                            self.pending_boot = Some(req);
                        }
                    }
                    Err(err) => {
                        if let Screen::Onboarding { ref mut error, .. } = self.screen {
                            *error = Some(format!("error: {err}"));
                        }
                    }
                }
                Task::none()
            }
            Message::Engine(evt) => self.handle_engine_event(evt),
            Message::SelectRoom(room) => {
                self.active_room = room.clone();
                self.show_verify_panel = false;
                self.replying_to = None;
                match room {
                    ActiveRoom::Nearby => self.unread_nearby = 0,
                    ActiveRoom::Channel(tag) => {
                        self.unread_channel.insert(tag, 0);
                    }
                    ActiveRoom::Direct(pid) => {
                        self.unread_dm.insert(pid, 0);
                    }
                }
                snap_messages_to_bottom()
            }
            Message::ComposerChanged(val) => {
                self.composer = val;
                if !self.composer.trim().is_empty() && !self.composer.starts_with('/') {
                    let should_notify = self
                        .last_local_typing_sent
                        .map(|t| t.elapsed() >= Duration::from_secs(2))
                        .unwrap_or(true);
                    if should_notify {
                        self.last_local_typing_sent = Some(Instant::now());
                        if let Some(eng) = &self.engine {
                            let target = match self.active_room {
                                ActiveRoom::Nearby => TypingTarget::Nearby,
                                ActiveRoom::Channel(tag) => TypingTarget::Channel(tag),
                                ActiveRoom::Direct(pid) => TypingTarget::Direct(pid),
                            };
                            eng.set_typing(target, true);
                        }
                    }
                }
                Task::none()
            }
            Message::SendMessage => {
                let raw = self.composer.trim().to_string();
                if raw.is_empty() {
                    return Task::none();
                }
                self.composer.clear();
                self.last_local_typing_sent = None;
                self.status_banner = None;

                // Handle built-in TUI slash commands: /send, /join, /leave
                if let Some(rest) = raw.strip_prefix("/send ") {
                    let path = parse_cli_path(rest);
                    if let Some(eng) = &self.engine {
                        eng.send_file(self.current_file_target(), path);
                    }
                    return Task::none();
                }
                if let Some(rest) = raw.strip_prefix("/join ") {
                    let mut parts = rest.trim().splitn(2, ' ');
                    let name = parts.next().unwrap_or("").trim();
                    let pass = parts.next().unwrap_or("").trim();
                    if name.is_empty() || pass.is_empty() {
                        self.status_banner = Some("usage: /join <#room> <passphrase>".into());
                    } else if let Some(eng) = &self.engine {
                        eng.join_channel(name.to_string(), pass.to_string());
                    }
                    return Task::none();
                }
                if raw == "/leave" {
                    if let ActiveRoom::Channel(tag) = self.active_room {
                        if let Some(eng) = &self.engine {
                            eng.leave_channel(tag);
                        }
                    }
                    return Task::none();
                }

                let reply_to = self.replying_to.take().map(|r| r.msg_id);
                if let Some(eng) = &self.engine {
                    match self.active_room {
                        ActiveRoom::Nearby => {
                            eng.set_typing(TypingTarget::Nearby, false);
                            eng.send_nearby(raw, reply_to);
                        }
                        ActiveRoom::Channel(tag) => {
                            eng.set_typing(TypingTarget::Channel(tag), false);
                            eng.send_channel(tag, raw, reply_to);
                        }
                        ActiveRoom::Direct(pid) => {
                            eng.set_typing(TypingTarget::Direct(pid), false);
                            eng.send_dm(pid, raw, reply_to);
                        }
                    }
                }
                snap_messages_to_bottom()
            }
            Message::StartReply {
                msg_id,
                sender_name,
                body,
            } => {
                self.replying_to = Some(ReplyDraft {
                    msg_id,
                    sender_name,
                    snippet: truncate_snippet(&body, 72),
                });
                Task::none()
            }
            Message::CancelReply => {
                self.replying_to = None;
                Task::none()
            }
            Message::ToggleJoinChannelPanel => {
                self.show_join_channel = !self.show_join_channel;
                if !self.show_join_channel {
                    self.join_channel_name.clear();
                    self.join_channel_pass.clear();
                }
                Task::none()
            }
            Message::JoinChannelNameChanged(v) => {
                self.join_channel_name = v;
                Task::none()
            }
            Message::JoinChannelPassChanged(v) => {
                self.join_channel_pass = v;
                Task::none()
            }
            Message::SubmitJoinChannel => {
                let name = self.join_channel_name.trim().to_string();
                let pass = self.join_channel_pass.clone();
                if name.is_empty() || pass.is_empty() {
                    self.status_banner =
                        Some("Enter both a channel name and a passphrase to join.".into());
                    return Task::none();
                }
                self.show_join_channel = false;
                self.join_channel_name.clear();
                self.join_channel_pass.clear();
                self.status_banner = None;
                if let Some(eng) = &self.engine {
                    eng.join_channel(name, pass);
                }
                Task::none()
            }
            Message::LeaveChannel(tag) => {
                if let Some(eng) = &self.engine {
                    eng.leave_channel(tag);
                }
                Task::none()
            }
            Message::OpenFilePicker => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Send file over BLE (max 5 MB)")
                        .pick_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::FilePicked,
            ),
            Message::FilePicked(Some(path)) | Message::FileDropped(path) => {
                self.file_hovered = false;
                if matches!(self.screen, Screen::Main) {
                    if let Some(eng) = &self.engine {
                        eng.send_file(self.current_file_target(), path);
                    }
                }
                Task::none()
            }
            Message::FilePicked(None) => Task::none(),
            Message::FileHoverChanged(hovered) => {
                if matches!(self.screen, Screen::Main) {
                    self.file_hovered = hovered;
                }
                Task::none()
            }
            Message::AcceptFile(tid) => {
                if let Some(eng) = &self.engine {
                    eng.accept_file(tid);
                }
                Task::none()
            }
            Message::DeclineFile(tid) => {
                if let Some(eng) = &self.engine {
                    eng.decline_file(tid);
                }
                Task::none()
            }
            Message::DismissFile(tid) => {
                self.file_transfers.remove(&tid);
                self.file_transfer_order.retain(|id| *id != tid);
                Task::none()
            }
            Message::Tick => {
                let now = Instant::now();
                self.typing_map.retain(|_, (_, exp)| *exp > now);
                Task::none()
            }
            Message::ToggleTheme => {
                self.color_mode = match self.color_mode {
                    ColorMode::Dark => ColorMode::Light,
                    ColorMode::Light => ColorMode::Dark,
                };
                Task::none()
            }
            Message::ToggleRadio => {
                if let Some(eng) = &self.engine {
                    eng.set_radio_enabled(!self.radio_active);
                }
                Task::none()
            }
            Message::ToggleVerifyPanel => {
                self.show_verify_panel = !self.show_verify_panel;
                Task::none()
            }
            Message::TogglePeerVerified(pid) => {
                if let Some(eng) = &self.engine {
                    eng.toggle_verified(pid);
                }
                Task::none()
            }
            Message::StartEditNickname => {
                self.editing_nickname = Some(self.my_nickname.clone());
                Task::none()
            }
            Message::EditNicknameChanged(val) => {
                self.editing_nickname = Some(val);
                Task::none()
            }
            Message::SaveNickname => {
                if let Some(name) = self.editing_nickname.take() {
                    let clean = name.trim().to_string();
                    if !clean.is_empty() {
                        if let Some(eng) = &self.engine {
                            eng.set_nickname(clean);
                        }
                    }
                }
                Task::none()
            }
            Message::CancelEditNickname => {
                self.editing_nickname = None;
                Task::none()
            }
            Message::DismissBanner => {
                self.status_banner = None;
                Task::none()
            }
        }
    }

    fn handle_engine_event(&mut self, evt: EngineEvent) -> Task<Message> {
        match evt {
            EngineEvent::Ready(snap) => {
                self.my_nickname = snap.profile_nickname;
                self.my_peer_id = Some(snap.my_peer_id);
                self.radio_backend = snap.backend_name;
                self.peers = snap.peers.into_iter().map(|p| (p.peer_id, p)).collect();
                self.channels = snap
                    .channels
                    .into_iter()
                    .map(|c| (c.room_tag, c))
                    .collect();
                self.nearby_messages = snap.nearby_messages;
                self.dm_messages = snap.dm_messages;
                self.channel_messages = snap.channel_messages;
                snap_messages_to_bottom()
            }
            EngineEvent::RadioState {
                active,
                backend,
                detail,
            } => {
                self.radio_active = active;
                self.radio_backend = backend;
                self.radio_detail = detail;
                Task::none()
            }
            EngineEvent::PeerUpdated(peer) => {
                self.peers.insert(peer.peer_id, peer);
                Task::none()
            }
            EngineEvent::ChannelJoined { channel, messages } => {
                let tag = channel.room_tag;
                self.channels.insert(tag, channel);
                self.channel_messages.insert(tag, messages);
                self.active_room = ActiveRoom::Channel(tag);
                self.unread_channel.insert(tag, 0);
                self.replying_to = None;
                snap_messages_to_bottom()
            }
            EngineEvent::ChannelLeft(tag) => {
                self.channels.remove(&tag);
                self.channel_messages.remove(&tag);
                self.unread_channel.remove(&tag);
                if self.active_room == ActiveRoom::Channel(tag) {
                    self.active_room = ActiveRoom::Nearby;
                    self.replying_to = None;
                }
                Task::none()
            }
            EngineEvent::MessageAdded(msg) => {
                let mut should_scroll = false;
                if msg.conversation == NEARBY_CONVERSATION {
                    if !self.nearby_messages.iter().any(|m| m.msg_id == msg.msg_id) {
                        self.nearby_messages.push(msg.clone());
                    }
                    if self.active_room == ActiveRoom::Nearby {
                        should_scroll = true;
                    } else if !msg.is_outgoing {
                        self.unread_nearby += 1;
                    }
                } else if let Some(hex_id) = msg.conversation.strip_prefix("dm:") {
                    if let Ok(pid) = PeerId::from_hex(hex_id) {
                        let list = self.dm_messages.entry(pid).or_default();
                        if !list.iter().any(|m| m.msg_id == msg.msg_id) {
                            list.push(msg.clone());
                        }
                        if self.active_room == ActiveRoom::Direct(pid) {
                            should_scroll = true;
                        } else if !msg.is_outgoing {
                            *self.unread_dm.entry(pid).or_insert(0) += 1;
                        }
                    }
                } else if let Some(hex_tag) = msg.conversation.strip_prefix("chan:") {
                    if let Ok(tag) = RoomTag::from_hex(hex_tag) {
                        let list = self.channel_messages.entry(tag).or_default();
                        if !list.iter().any(|m| m.msg_id == msg.msg_id) {
                            list.push(msg.clone());
                        }
                        if self.active_room == ActiveRoom::Channel(tag) {
                            should_scroll = true;
                        } else if !msg.is_outgoing {
                            *self.unread_channel.entry(tag).or_insert(0) += 1;
                        }
                    }
                }

                self.typing_map.remove(&(msg.conversation, msg.sender_id));

                if should_scroll {
                    snap_messages_to_bottom()
                } else {
                    Task::none()
                }
            }
            EngineEvent::MessageStatusUpdated {
                conversation,
                msg_id,
                status,
                queued_count_for_peer,
            } => {
                if conversation == NEARBY_CONVERSATION {
                    if let Some(m) = self.nearby_messages.iter_mut().find(|m| m.msg_id == msg_id) {
                        m.status = status;
                    }
                } else if let Some(hex_id) = conversation.strip_prefix("dm:") {
                    if let Ok(pid) = PeerId::from_hex(hex_id) {
                        if let Some(list) = self.dm_messages.get_mut(&pid) {
                            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                                m.status = status;
                            }
                        }
                    }
                } else if let Some(hex_tag) = conversation.strip_prefix("chan:") {
                    if let Ok(tag) = RoomTag::from_hex(hex_tag) {
                        if let Some(list) = self.channel_messages.get_mut(&tag) {
                            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                                m.status = status;
                            }
                        }
                    }
                }
                if let Some((pid, q)) = queued_count_for_peer {
                    if let Some(p) = self.peers.get_mut(&pid) {
                        p.queued_count = q;
                    }
                }
                Task::none()
            }
            EngineEvent::FileTransferUpdated(view) => {
                let tid = view.transfer_id;
                let is_new = !self.file_transfers.contains_key(&tid);
                if is_new {
                    self.file_transfer_order.push(tid);
                    // Bump unread count if a new incoming file offer arrives in another room.
                    if !view.is_outgoing && view.conversation != self.active_conversation_key() {
                        if view.conversation == NEARBY_CONVERSATION {
                            self.unread_nearby += 1;
                        } else if let Some(h) = view.conversation.strip_prefix("dm:") {
                            if let Ok(pid) = PeerId::from_hex(h) {
                                *self.unread_dm.entry(pid).or_insert(0) += 1;
                            }
                        } else if let Some(h) = view.conversation.strip_prefix("chan:") {
                            if let Ok(tag) = RoomTag::from_hex(h) {
                                *self.unread_channel.entry(tag).or_insert(0) += 1;
                            }
                        }
                    }
                }
                self.file_transfers.insert(tid, view);
                Task::none()
            }
            EngineEvent::TypingUpdated {
                sender_id,
                sender_name,
                target,
                is_typing,
            } => {
                let conv_key = match target {
                    TypingTarget::Nearby => NEARBY_CONVERSATION.to_string(),
                    TypingTarget::Direct(_) => dm_conversation_key(sender_id),
                    TypingTarget::Channel(tag) => channel_conversation_key(tag),
                };
                if is_typing {
                    self.typing_map.insert(
                        (conv_key, sender_id),
                        (sender_name, Instant::now() + Duration::from_secs(4)),
                    );
                } else {
                    self.typing_map.remove(&(conv_key, sender_id));
                }
                Task::none()
            }
            EngineEvent::NicknameUpdated(name) => {
                self.my_nickname = name;
                Task::none()
            }
            EngineEvent::Error(err) => {
                self.status_banner = Some(err);
                Task::none()
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let p = palette(self.color_mode);
        match &self.screen {
            Screen::Loading => container(text("booting relay0...").size(13).color(p.text_muted))
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .style(box_style(p.bg_canvas, None))
                .into(),
            Screen::Onboarding {
                nickname_input,
                error,
            } => self.view_onboarding(p, nickname_input, error.as_deref()),
            Screen::Main => self.view_main(p),
        }
    }

    fn view_onboarding<'a>(
        &'a self,
        p: Palette,
        nickname_input: &'a str,
        error: Option<&'a str>,
    ) -> Element<'a, Message> {
        let header = container(
            row![
                text("RELAY0 :: INIT").size(13).color(p.accent),
                horizontal_space(),
                text("ble // zero-pairing // e2ee")
                    .size(11)
                    .color(p.text_muted),
            ]
            .align_y(Vertical::Center),
        )
        .width(Length::Fill)
        .padding([8, 12])
        .style(box_style(p.bg_bar, None));

        let prompt_row = row![
            text("nick >").size(13).color(p.accent),
            text_input("enter display handle", nickname_input)
                .on_input(Message::OnboardingNameChanged)
                .on_submit(Message::OnboardingSubmit)
                .padding([6, 8])
                .size(13)
                .style(tui_input_style(p)),
            button(text("[ enter ]").size(12))
                .padding([6, 10])
                .style(tui_cmd_button(p, true))
                .on_press(Message::OnboardingSubmit),
        ]
        .spacing(8)
        .align_y(Vertical::Center);

        let mut body = column![
            text("offline peer-to-peer bluetooth messaging.")
                .size(12)
                .color(p.text_secondary),
            text("local ed25519/x25519 keys are generated on first launch.")
                .size(12)
                .color(p.text_muted),
            Space::with_height(6),
            prompt_row,
        ]
        .spacing(8)
        .padding(14);

        if let Some(err) = error {
            body = body.push(text(err).size(12).color(p.err));
        }

        let frame = container(column![header, horizontal_rule(1), body])
            .width(480)
            .style(box_style(p.bg_pane, Some(p.border)));

        container(frame)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(box_style(p.bg_canvas, None))
            .into()
    }

    fn view_main(&self, p: Palette) -> Element<'_, Message> {
        let top_bar = self.view_top_bar(p);
        let sidebar = self.view_sidebar(p);
        let chat_pane = self.view_chat_pane(p);

        let workspace = row![sidebar, chat_pane]
            .spacing(8)
            .height(Length::Fill)
            .width(Length::Fill);

        let root = column![top_bar, workspace]
            .spacing(8)
            .padding(8)
            .width(Length::Fill)
            .height(Length::Fill);

        container(root)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(box_style(p.bg_canvas, None))
            .into()
    }

    fn view_top_bar(&self, p: Palette) -> Element<'_, Message> {
        let backend_short = if self.radio_backend.to_ascii_lowercase().contains("mock") {
            "MOCK"
        } else if self.radio_backend.to_ascii_lowercase().contains("bluez")
            || self.radio_backend.to_ascii_lowercase().contains("winrt")
        {
            "BLE"
        } else {
            self.radio_backend.as_str()
        };

        let radio_status = if self.radio_active {
            format!("[{backend_short}: ON]")
        } else {
            format!("[{backend_short}: OFF]")
        };
        let radio_color = if self.radio_active { p.ok } else { p.warn };

        let peer_short = self
            .my_peer_id
            .map(|id| id.short())
            .unwrap_or_else(|| "--------".into());

        let theme_label = match self.color_mode {
            ColorMode::Dark => "[light]",
            ColorMode::Light => "[dark]",
        };
        let radio_btn_label = if self.radio_active {
            "[radio:pause]"
        } else {
            "[radio:resume]"
        };

        let identity_block: Element<'_, Message> = if let Some(draft) = &self.editing_nickname {
            row![
                text("nick:").size(12).color(p.text_muted),
                text_input("handle", draft)
                    .on_input(Message::EditNicknameChanged)
                    .on_submit(Message::SaveNickname)
                    .padding([3, 6])
                    .width(120)
                    .size(12)
                    .style(tui_input_style(p)),
                button(text("[ok]").size(11))
                    .padding([3, 6])
                    .style(tui_cmd_button(p, true))
                    .on_press(Message::SaveNickname),
                button(text("[esc]").size(11))
                    .padding([3, 6])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::CancelEditNickname),
            ]
            .spacing(6)
            .align_y(Vertical::Center)
            .into()
        } else {
            row![
                text(format!("{}@{}", self.my_nickname, peer_short))
                    .size(12)
                    .color(p.text_primary),
                button(text("[nick]").size(11))
                    .padding([3, 6])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::StartEditNickname),
            ]
            .spacing(8)
            .align_y(Vertical::Center)
            .into()
        };

        let bar = row![
            text("RELAY0").size(13).color(p.accent),
            text("|").size(12).color(p.border),
            text(radio_status).size(12).color(radio_color),
            text("|").size(12).color(p.border),
            identity_block,
            horizontal_space(),
            button(text(radio_btn_label).size(11))
                .padding([3, 7])
                .style(tui_cmd_button(p, !self.radio_active))
                .on_press(Message::ToggleRadio),
            button(text(theme_label).size(11))
                .padding([3, 7])
                .style(tui_cmd_button(p, false))
                .on_press(Message::ToggleTheme),
        ]
        .spacing(10)
        .align_y(Vertical::Center);

        container(bar)
            .width(Length::Fill)
            .padding([6, 10])
            .style(box_style(p.bg_bar, Some(p.border)))
            .into()
    }

    fn view_sidebar(&self, p: Palette) -> Element<'_, Message> {
        let channels_hdr = container(
            row![
                text("CHANNELS").size(11).color(p.text_muted),
                horizontal_space(),
                button(text(if self.show_join_channel { "[esc]" } else { "[+join]" }).size(10))
                    .padding([2, 6])
                    .style(tui_cmd_button(p, self.show_join_channel))
                    .on_press(Message::ToggleJoinChannelPanel),
            ]
            .align_y(Vertical::Center),
        )
        .width(Length::Fill)
        .padding([6, 10])
        .style(box_style(p.bg_bar, None));

        // Channel list: #nearby + stealth encrypted channels
        let mut chan_col = column![].spacing(2);

        if self.show_join_channel {
            let join_box = container(
                column![
                    text("join / create stealth room")
                        .size(10)
                        .color(p.text_muted),
                    text_input("#room-name", &self.join_channel_name)
                        .on_input(Message::JoinChannelNameChanged)
                        .on_submit(Message::SubmitJoinChannel)
                        .padding([4, 6])
                        .size(12)
                        .style(tui_input_style(p)),
                    text_input("passphrase", &self.join_channel_pass)
                        .secure(true)
                        .on_input(Message::JoinChannelPassChanged)
                        .on_submit(Message::SubmitJoinChannel)
                        .padding([4, 6])
                        .size(12)
                        .style(tui_input_style(p)),
                    row![
                        horizontal_space(),
                        button(text("[join]").size(11))
                            .padding([3, 8])
                            .style(tui_cmd_button(p, true))
                            .on_press(Message::SubmitJoinChannel),
                    ],
                ]
                .spacing(5),
            )
            .width(Length::Fill)
            .padding(8)
            .style(box_style(p.bg_bar, Some(p.border)));

            chan_col = chan_col.push(join_box).push(Space::with_height(4));
        }

        let nearby_selected = self.active_room == ActiveRoom::Nearby;
        let nearby_prefix = if nearby_selected { ">" } else { " " };
        let mut nearby_row = row![
            text(format!("{nearby_prefix} #nearby"))
                .size(13)
                .color(if nearby_selected {
                    p.accent
                } else {
                    p.text_primary
                }),
            horizontal_space(),
        ]
        .align_y(Vertical::Center);
        if self.unread_nearby > 0 {
            nearby_row = nearby_row.push(
                text(format!("(+{})", self.unread_nearby))
                    .size(11)
                    .color(p.accent),
            );
        }
        chan_col = chan_col.push(
            button(nearby_row)
                .width(Length::Fill)
                .padding([5, 8])
                .style(tui_row_button(p, nearby_selected))
                .on_press(Message::SelectRoom(ActiveRoom::Nearby)),
        );

        let mut sorted_chans: Vec<&ChannelState> = self.channels.values().collect();
        sorted_chans.sort_by(|a, b| a.name.cmp(&b.name));
        for ch in sorted_chans {
            let selected = self.active_room == ActiveRoom::Channel(ch.room_tag);
            let prefix = if selected { ">" } else { " " };
            let unread = self.unread_channel.get(&ch.room_tag).copied().unwrap_or(0);
            let mut ch_row = row![
                text(format!("{prefix} #{}", ch.name))
                    .size(13)
                    .color(if selected { p.accent } else { p.text_primary }),
                horizontal_space(),
                text("[enc]").size(10).color(p.ok),
            ]
            .spacing(5)
            .align_y(Vertical::Center);
            if unread > 0 {
                ch_row = ch_row.push(text(format!("(+{unread})")).size(11).color(p.accent));
            }
            chan_col = chan_col.push(
                button(ch_row)
                    .width(Length::Fill)
                    .padding([5, 8])
                    .style(tui_row_button(p, selected))
                    .on_press(Message::SelectRoom(ActiveRoom::Channel(ch.room_tag))),
            );
        }

        // Sort peers: online first, then most recently seen.
        let mut sorted_peers: Vec<&PeerState> = self.peers.values().collect();
        sorted_peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.nickname.cmp(&b.nickname))
        });
        let online_count = sorted_peers.iter().filter(|peer| peer.online).count();

        let mut peer_col = column![].spacing(2);
        if sorted_peers.is_empty() {
            peer_col = peer_col.push(
                container(text("  (scanning...)").size(12).color(p.text_muted)).padding([4, 8]),
            );
        } else {
            for peer in sorted_peers {
                let selected = self.active_room == ActiveRoom::Direct(peer.peer_id);
                let prefix = if selected { ">" } else { " " };
                let name_color = if selected {
                    p.accent
                } else if peer.online {
                    p.text_primary
                } else {
                    p.text_muted
                };

                let mut meta_parts: Vec<(String, iced::Color)> = Vec::new();
                if peer.verified {
                    meta_parts.push(("[V]".into(), p.ok));
                }
                if peer.queued_count > 0 {
                    meta_parts.push((format!("[{}Q]", peer.queued_count), p.warn));
                }
                let unread = self.unread_dm.get(&peer.peer_id).copied().unwrap_or(0);
                if unread > 0 {
                    meta_parts.push((format!("(+{unread})"), p.accent));
                }
                if peer.online {
                    let dbm = peer.rssi.unwrap_or(-55);
                    meta_parts.push((format!("{dbm}dB"), p.text_muted));
                } else {
                    meta_parts.push(("off".into(), p.text_muted));
                }

                let mut item = row![
                    text(format!("{prefix} @{}", peer.nickname))
                        .size(13)
                        .color(name_color),
                    horizontal_space(),
                ]
                .spacing(5)
                .align_y(Vertical::Center);

                for (label, color) in meta_parts {
                    item = item.push(text(label).size(11).color(color));
                }

                peer_col = peer_col.push(
                    button(item)
                        .width(Length::Fill)
                        .padding([5, 8])
                        .style(tui_row_button(p, selected))
                        .on_press(Message::SelectRoom(ActiveRoom::Direct(peer.peer_id))),
                );
            }
        }

        let peers_hdr = container(
            row![
                text("PEERS").size(11).color(p.text_muted),
                horizontal_space(),
                text(format!("{online_count} in range"))
                    .size(11)
                    .color(p.text_muted),
            ]
            .align_y(Vertical::Center),
        )
        .width(Length::Fill)
        .padding([6, 10])
        .style(box_style(p.bg_bar, None));

        let footer = container(text(&self.radio_detail).size(10).color(p.text_muted))
            .width(Length::Fill)
            .padding([6, 10])
            .style(box_style(p.bg_bar, None));

        let pane_content = column![
            channels_hdr,
            horizontal_rule(1),
            container(chan_col).padding([4, 4]),
            horizontal_rule(1),
            peers_hdr,
            horizontal_rule(1),
            scrollable(container(peer_col).padding([4, 4])).height(Length::Fill),
            horizontal_rule(1),
            footer,
        ]
        .width(Length::Fill)
        .height(Length::Fill);

        container(pane_content)
            .width(250)
            .height(Length::Fill)
            .style(box_style(p.bg_pane, Some(p.border)))
            .into()
    }

    fn view_chat_pane(&self, p: Palette) -> Element<'_, Message> {
        let (header, active_conv_key, messages, placeholder, dm_peer_opt) = match self.active_room {
            ActiveRoom::Nearby => {
                let online_peers = self.peers.values().filter(|peer| peer.online).count();
                let hdr = row![
                    text("#nearby").size(13).color(p.accent),
                    text("::").size(12).color(p.border),
                    text(format!("signed broadcast | {online_peers} in range"))
                        .size(12)
                        .color(p.text_secondary),
                    horizontal_space(),
                ]
                .spacing(8)
                .align_y(Vertical::Center);
                (
                    hdr,
                    NEARBY_CONVERSATION.to_string(),
                    self.nearby_messages.as_slice(),
                    "message #nearby... (or /send <path>, /join #room pass)".to_string(),
                    None,
                )
            }
            ActiveRoom::Channel(tag) => {
                let name = self
                    .channels
                    .get(&tag)
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| tag.short());
                let hdr = row![
                    text(format!("#{name}")).size(13).color(p.accent),
                    text("::").size(12).color(p.border),
                    text(format!("stealth e2ee channel | tag:{}", tag.short()))
                        .size(12)
                        .color(p.ok),
                    horizontal_space(),
                    button(text("[leave]").size(11))
                        .padding([3, 7])
                        .style(tui_cmd_button(p, false))
                        .on_press(Message::LeaveChannel(tag)),
                ]
                .spacing(8)
                .align_y(Vertical::Center);
                let msgs = self
                    .channel_messages
                    .get(&tag)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                (
                    hdr,
                    channel_conversation_key(tag),
                    msgs,
                    format!("encrypted message to #{name}... (or /send <path>)"),
                    None,
                )
            }
            ActiveRoom::Direct(pid) => {
                let peer = self.peers.get(&pid);
                let name = peer
                    .map(|pr| pr.nickname.clone())
                    .unwrap_or_else(|| pid.short());
                let (state_text, state_color) = match peer {
                    Some(pr) if pr.online => {
                        (format!("e2ee | {}dBm", pr.rssi.unwrap_or(-55)), p.ok)
                    }
                    Some(_) => ("e2ee | out of range (auto-queue)".into(), p.warn),
                    None => ("offline".into(), p.text_muted),
                };
                let verified = peer.map(|pr| pr.verified).unwrap_or(false);
                let verify_label = if verified { "[verified]" } else { "[verify]" };

                let hdr = row![
                    text(format!("@{name}")).size(13).color(p.accent),
                    text("::").size(12).color(p.border),
                    text(state_text).size(12).color(state_color),
                    horizontal_space(),
                    button(text(verify_label).size(11))
                        .padding([3, 7])
                        .style(tui_cmd_button(p, self.show_verify_panel || verified))
                        .on_press(Message::ToggleVerifyPanel),
                ]
                .spacing(8)
                .align_y(Vertical::Center);

                let msgs = self
                    .dm_messages
                    .get(&pid)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);

                (
                    hdr,
                    dm_conversation_key(pid),
                    msgs,
                    format!("encrypted dm to @{name}... (or /send <path>)"),
                    peer,
                )
            }
        };

        let header_bar = container(header)
            .width(Length::Fill)
            .padding([6, 12])
            .style(box_style(p.bg_bar, None));

        let mut pane = column![header_bar, horizontal_rule(1)];

        if self.file_hovered {
            pane = pane
                .push(
                    container(
                        text("-- drop file anywhere on window to send over BLE (max 5 MB) --")
                            .size(12)
                            .color(p.accent),
                    )
                    .width(Length::Fill)
                    .padding([6, 12])
                    .style(box_style(p.bg_selected, None)),
                )
                .push(horizontal_rule(1));
        }

        if let Some(err) = &self.status_banner {
            pane = pane
                .push(
                    container(
                        row![
                            text(format!("! {err}")).size(12).color(p.err),
                            horizontal_space(),
                            button(text("[x]").size(10))
                                .padding([2, 6])
                                .style(tui_cmd_button(p, false))
                                .on_press(Message::DismissBanner),
                        ]
                        .align_y(Vertical::Center),
                    )
                    .width(Length::Fill)
                    .padding([6, 12])
                    .style(box_style(p.bg_bar, None)),
                )
                .push(horizontal_rule(1));
        }

        if self.show_verify_panel {
            if let Some(peer) = dm_peer_opt {
                let btn_label = if peer.verified {
                    "[unverify]"
                } else {
                    "[mark verified]"
                };
                let drawer = container(
                    row![
                        text("safety-code:").size(12).color(p.text_muted),
                        text(&peer.safety_code).size(13).color(p.accent),
                        text(format!("(id:{})", peer.peer_id.short()))
                            .size(11)
                            .color(p.text_muted),
                        horizontal_space(),
                        button(text(btn_label).size(11))
                            .padding([3, 8])
                            .style(tui_cmd_button(p, !peer.verified))
                            .on_press(Message::TogglePeerVerified(peer.peer_id)),
                    ]
                    .spacing(10)
                    .align_y(Vertical::Center),
                )
                .width(Length::Fill)
                .padding([7, 12])
                .style(box_style(p.bg_bar, None));

                pane = pane.push(drawer).push(horizontal_rule(1));
            }
        }

        // Active / pending file transfers for the active conversation
        let room_transfers: Vec<&FileTransferView> = self
            .file_transfer_order
            .iter()
            .filter_map(|id| self.file_transfers.get(id))
            .filter(|ft| ft.conversation == active_conv_key)
            .collect();

        if !room_transfers.is_empty() {
            let mut tf_col = column![].spacing(4).padding([6, 12]);
            for ft in room_transfers {
                tf_col = tf_col.push(self.view_file_transfer_row(p, ft));
            }
            pane = pane
                .push(
                    container(tf_col)
                        .width(Length::Fill)
                        .style(box_style(p.bg_bar, None)),
                )
                .push(horizontal_rule(1));
        }

        // Build fast lookup table for quoted reply rendering inside this room.
        let msg_lookup: HashMap<[u8; 16], &StoredMessage> =
            messages.iter().map(|m| (m.msg_id, m)).collect();

        // IRC / TUI log feed
        let mut feed = column![].spacing(3).padding([10, 12]);
        if messages.is_empty() {
            let empty_hint = match self.active_room {
                ActiveRoom::Nearby => {
                    "-- no messages in #nearby. click any message to reply, or drop a file to send."
                }
                ActiveRoom::Channel(_) => {
                    "-- stealth room ready. only peers with the same #name + passphrase can read this room."
                }
                ActiveRoom::Direct(_) => {
                    "-- no messages yet. dms are e2ee and queue automatically if peer is offline."
                }
            };
            feed = feed.push(text(empty_hint).size(12).color(p.text_muted));
        } else {
            for msg in messages {
                feed = feed.push(self.view_log_line(p, msg, &msg_lookup));
            }
        }

        let scroll_feed = scrollable(feed)
            .id(scrollable::Id::new(MESSAGES_SCROLL_ID))
            .width(Length::Fill)
            .height(Length::Fill);

        // Typing indicator line
        let typers: Vec<String> = self
            .typing_map
            .iter()
            .filter(|((conv, _), _)| conv == &active_conv_key)
            .map(|(_, (name, _))| name.clone())
            .collect();

        let typing_line: Element<'_, Message> = if typers.is_empty() {
            Space::with_height(18).into()
        } else {
            let label = if typers.len() == 1 {
                format!("-- {} is typing...", typers[0])
            } else {
                format!("-- {} are typing...", typers.join(", "))
            };
            container(text(label).size(11).color(p.text_muted))
                .padding([2, 12])
                .into()
        };

        pane = pane.push(scroll_feed).push(typing_line);

        // Active reply quote strip above prompt
        if let Some(reply) = &self.replying_to {
            pane = pane.push(horizontal_rule(1)).push(
                container(
                    row![
                        text("replying to").size(11).color(p.text_muted),
                        text(format!("<{}>:", reply.sender_name))
                            .size(11)
                            .color(p.accent),
                        text(format!("\"{}\"", reply.snippet))
                            .size(11)
                            .color(p.text_secondary)
                            .width(Length::Fill),
                        button(text("[esc]").size(10))
                            .padding([2, 6])
                            .style(tui_cmd_button(p, false))
                            .on_press(Message::CancelReply),
                    ]
                    .spacing(6)
                    .align_y(Vertical::Center),
                )
                .width(Length::Fill)
                .padding([5, 12])
                .style(box_style(p.bg_bar, None)),
            );
        }

        // TUI prompt input bar with [file] + [send]
        let prompt_bar = container(
            row![
                text(">").size(13).color(p.accent),
                text_input(&placeholder, &self.composer)
                    .on_input(Message::ComposerChanged)
                    .on_submit(Message::SendMessage)
                    .padding([6, 4])
                    .size(13)
                    .style(tui_bare_input_style(p)),
                button(text("[file]").size(11))
                    .padding([4, 8])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::OpenFilePicker),
                button(text("[send]").size(11))
                    .padding([4, 8])
                    .style(tui_cmd_button(p, !self.composer.trim().is_empty()))
                    .on_press(Message::SendMessage),
            ]
            .spacing(8)
            .align_y(Vertical::Center),
        )
        .width(Length::Fill)
        .padding([6, 12])
        .style(box_style(p.bg_bar, None));

        pane = pane.push(horizontal_rule(1)).push(prompt_bar);

        container(pane)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(box_style(p.bg_pane, Some(p.border)))
            .into()
    }

    fn view_file_transfer_row<'a>(
        &self,
        p: Palette,
        ft: &'a FileTransferView,
    ) -> Element<'a, Message> {
        let size_str = format_bytes(ft.total_bytes);
        let pct = if ft.total_chunks == 0 {
            100
        } else {
            ((ft.transferred_chunks as u64 * 100) / ft.total_chunks as u64).min(100) as usize
        };
        let bar = ascii_progress_bar(pct, 16);

        match &ft.status {
            FileTransferStatus::PendingOffer => row![
                text("[FILE OFFER]").size(11).color(p.warn),
                text(format!("<{}> \"{}\" ({size_str})", ft.peer_name, ft.filename))
                    .size(12)
                    .color(p.text_primary)
                    .width(Length::Fill),
                button(text("[accept]").size(11))
                    .padding([2, 8])
                    .style(tui_cmd_button(p, true))
                    .on_press(Message::AcceptFile(ft.transfer_id)),
                button(text("[decline]").size(11))
                    .padding([2, 8])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::DeclineFile(ft.transfer_id)),
            ]
            .spacing(8)
            .align_y(Vertical::Center)
            .into(),
            FileTransferStatus::WaitingAccept => row![
                text("[FILE WAIT]").size(11).color(p.text_muted),
                text(format!(
                    "\"{}\" ({size_str}) waiting for accept...",
                    ft.filename
                ))
                .size(12)
                .color(p.text_secondary)
                .width(Length::Fill),
                button(text("[x]").size(10))
                    .padding([2, 6])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::DismissFile(ft.transfer_id)),
            ]
            .spacing(8)
            .align_y(Vertical::Center)
            .into(),
            FileTransferStatus::Transferring => {
                let tag = if ft.is_outgoing {
                    "[FILE TX]"
                } else {
                    "[FILE RX]"
                };
                row![
                    text(tag).size(11).color(p.accent),
                    text(&ft.filename).size(12).color(p.text_primary),
                    text(format!("{bar} {pct:>3}% ({size_str})"))
                        .size(11)
                        .color(p.text_secondary)
                        .width(Length::Fill),
                ]
                .spacing(8)
                .align_y(Vertical::Center)
                .into()
            }
            FileTransferStatus::Completed { saved_path } => {
                let detail = match saved_path {
                    Some(path) => format!("saved -> {}", path.display()),
                    None => format!("sent ({size_str})"),
                };
                row![
                    text("[FILE OK]").size(11).color(p.ok),
                    text(format!("{} — {detail}", ft.filename))
                        .size(12)
                        .color(p.text_secondary)
                        .width(Length::Fill),
                    button(text("[x]").size(10))
                        .padding([2, 6])
                        .style(tui_cmd_button(p, false))
                        .on_press(Message::DismissFile(ft.transfer_id)),
                ]
                .spacing(8)
                .align_y(Vertical::Center)
                .into()
            }
            FileTransferStatus::Declined => row![
                text("[FILE DECLINED]").size(11).color(p.warn),
                text(&ft.filename)
                    .size(12)
                    .color(p.text_muted)
                    .width(Length::Fill),
                button(text("[x]").size(10))
                    .padding([2, 6])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::DismissFile(ft.transfer_id)),
            ]
            .spacing(8)
            .align_y(Vertical::Center)
            .into(),
            FileTransferStatus::Failed(reason) => row![
                text("[FILE ERR]").size(11).color(p.err),
                text(format!("{} — {reason}", ft.filename))
                    .size(12)
                    .color(p.err)
                    .width(Length::Fill),
                button(text("[x]").size(10))
                    .padding([2, 6])
                    .style(tui_cmd_button(p, false))
                    .on_press(Message::DismissFile(ft.transfer_id)),
            ]
            .spacing(8)
            .align_y(Vertical::Center)
            .into(),
        }
    }

    fn view_log_line<'a>(
        &self,
        p: Palette,
        msg: &'a StoredMessage,
        lookup: &HashMap<[u8; 16], &'a StoredMessage>,
    ) -> Element<'a, Message> {
        let time_str = format_timestamp(msg.timestamp_ms);
        let display_sender = if msg.is_outgoing {
            self.my_nickname.as_str()
        } else {
            msg.sender_name.as_str()
        };
        let nick_color = if msg.is_outgoing {
            p.self_nick
        } else {
            p.peer_nick
        };

        let mut line = row![
            text(time_str).size(12).color(p.text_muted),
            text(format!("<{display_sender}>"))
                .size(12)
                .color(nick_color),
            text(&msg.body)
                .size(13)
                .color(p.text_primary)
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Start)
        .width(Length::Fill);

        if msg.is_outgoing {
            let (tag, color) = match msg.status {
                DeliveryStatus::Queued => ("[queued]", p.warn),
                DeliveryStatus::Sent => ("[sent]", p.text_muted),
                DeliveryStatus::Delivered => ("[ok]", p.ok),
                DeliveryStatus::Failed => ("[err]", p.err),
            };
            line = line.push(text(tag).size(11).color(color));
        }

        let mut block = column![].spacing(1).width(Length::Fill);

        // Render quoted reply header if this message replies to another message
        if let Some(parent_id) = msg.reply_to {
            let quote_text = match lookup.get(&parent_id) {
                Some(parent) => {
                    let who = if parent.is_outgoing {
                        self.my_nickname.as_str()
                    } else {
                        parent.sender_name.as_str()
                    };
                    format!("      |-> <{who}> {}", truncate_snippet(&parent.body, 64))
                }
                None => "      |-> (replied message)".to_string(),
            };
            block = block.push(text(quote_text).size(11).color(p.text_muted));
        }

        block = block.push(line);

        let is_selected_reply = self
            .replying_to
            .as_ref()
            .map(|r| r.msg_id == msg.msg_id)
            .unwrap_or(false);

        button(block)
            .width(Length::Fill)
            .padding([3, 4])
            .style(tui_row_button(p, is_selected_reply))
            .on_press(Message::StartReply {
                msg_id: msg.msg_id,
                sender_name: display_sender.to_string(),
                body: msg.body.clone(),
            })
            .into()
    }
}

fn ascii_progress_bar(percent: usize, width: usize) -> String {
    let filled = (percent * width) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let single_line = s.replace(['\r', '\n'], " ");
    let mut chars = single_line.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

fn parse_cli_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

fn snap_messages_to_bottom() -> Task<Message> {
    scrollable::snap_to(
        scrollable::Id::new(MESSAGES_SCROLL_ID),
        scrollable::RelativeOffset::END,
    )
}

fn format_timestamp(ts_ms: i64) -> String {
    Local
        .timestamp_millis_opt(ts_ms)
        .single()
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_else(|| "--:--".into())
}

fn engine_worker_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(128, |mut output| async move {
        let (boot_tx, mut boot_rx) = tokio::sync::mpsc::unbounded_channel::<BootEngineRequest>();
        let _ = output.send(Message::WorkerReady(boot_tx)).await;

        while let Some(req) = boot_rx.recv().await {
            match spawn_engine(req.storage, req.db_path, req.profile, req.mode).await {
                Ok((handle, mut evt_rx)) => {
                    let _ = output.send(Message::EngineStarted(handle)).await;
                    while let Some(evt) = evt_rx.recv().await {
                        let _ = output.send(Message::Engine(evt)).await;
                    }
                }
                Err(err) => {
                    let _ = output
                        .send(Message::Engine(EngineEvent::Error(format!(
                            "transport startup error: {err}"
                        ))))
                        .await;
                }
            }
        }
    })
}
