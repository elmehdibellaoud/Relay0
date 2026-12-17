use crate::engine::{spawn_engine, EngineEvent, EngineHandle, PeerState};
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
use relay0_protocol::{DeliveryStatus, PeerId, TypingTarget};
use relay0_storage::{
    dm_conversation_key, LocalProfile, Storage, StoredMessage, NEARBY_CONVERSATION,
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
    Direct(PeerId),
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

    // Controls
    ToggleTheme,
    ToggleRadio,
    ToggleVerifyPanel,
    TogglePeerVerified(PeerId),
    StartEditNickname,
    EditNicknameChanged(String),
    SaveNickname,
    CancelEditNickname,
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

    // Rooms, Peers & Messages
    active_room: ActiveRoom,
    peers: HashMap<PeerId, PeerState>,
    nearby_messages: Vec<StoredMessage>,
    dm_messages: HashMap<PeerId, Vec<StoredMessage>>,
    unread_nearby: usize,
    unread_dm: HashMap<PeerId, usize>,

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
            nearby_messages: Vec::new(),
            dm_messages: HashMap::new(),
            unread_nearby: 0,
            unread_dm: HashMap::new(),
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
        Subscription::batch([
            Subscription::run(engine_worker_stream),
            iced::time::every(Duration::from_millis(600)).map(|_| Message::Tick),
        ])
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
                match room {
                    ActiveRoom::Nearby => self.unread_nearby = 0,
                    ActiveRoom::Direct(pid) => {
                        self.unread_dm.insert(pid, 0);
                    }
                }
                snap_messages_to_bottom()
            }
            Message::ComposerChanged(val) => {
                self.composer = val;
                if !self.composer.trim().is_empty() {
                    let should_notify = self
                        .last_local_typing_sent
                        .map(|t| t.elapsed() >= Duration::from_secs(2))
                        .unwrap_or(true);
                    if should_notify {
                        self.last_local_typing_sent = Some(Instant::now());
                        if let Some(eng) = &self.engine {
                            let target = match self.active_room {
                                ActiveRoom::Nearby => TypingTarget::Nearby,
                                ActiveRoom::Direct(pid) => TypingTarget::Direct(pid),
                            };
                            eng.set_typing(target, true);
                        }
                    }
                }
                Task::none()
            }
            Message::SendMessage => {
                let body = self.composer.trim().to_string();
                if body.is_empty() {
                    return Task::none();
                }
                self.composer.clear();
                self.last_local_typing_sent = None;
                if let Some(eng) = &self.engine {
                    match self.active_room {
                        ActiveRoom::Nearby => {
                            eng.set_typing(TypingTarget::Nearby, false);
                            eng.send_nearby(body);
                        }
                        ActiveRoom::Direct(pid) => {
                            eng.set_typing(TypingTarget::Direct(pid), false);
                            eng.send_dm(pid, body);
                        }
                    }
                }
                snap_messages_to_bottom()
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
        }
    }

    fn handle_engine_event(&mut self, evt: EngineEvent) -> Task<Message> {
        match evt {
            EngineEvent::Ready(snap) => {
                self.my_nickname = snap.profile_nickname;
                self.my_peer_id = Some(snap.my_peer_id);
                self.radio_backend = snap.backend_name;
                self.peers = snap.peers.into_iter().map(|p| (p.peer_id, p)).collect();
                self.nearby_messages = snap.nearby_messages;
                self.dm_messages = snap.dm_messages;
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
                }
                if let Some((pid, q)) = queued_count_for_peer {
                    if let Some(p) = self.peers.get_mut(&pid) {
                        p.queued_count = q;
                    }
                }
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
            text("offline peer-to-peer bluetooth messaging.").size(12).color(p.text_secondary),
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
        } else if self.radio_backend.to_ascii_lowercase().contains("bluez") {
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
        let nearby_selected = self.active_room == ActiveRoom::Nearby;
        let nearby_prefix = if nearby_selected { ">" } else { " " };

        let mut nearby_row = row![
            text(format!("{nearby_prefix} #nearby")).size(13).color(if nearby_selected {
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

        let nearby_btn = button(nearby_row)
            .width(Length::Fill)
            .padding([5, 8])
            .style(tui_row_button(p, nearby_selected))
            .on_press(Message::SelectRoom(ActiveRoom::Nearby));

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

                let btn = button(item)
                    .width(Length::Fill)
                    .padding([5, 8])
                    .style(tui_row_button(p, selected))
                    .on_press(Message::SelectRoom(ActiveRoom::Direct(peer.peer_id)));

                peer_col = peer_col.push(btn);
            }
        }

        let channels_hdr = container(text("CHANNELS").size(11).color(p.text_muted))
            .width(Length::Fill)
            .padding([6, 10])
            .style(box_style(p.bg_bar, None));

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
            container(nearby_btn).padding([4, 4]),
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
            .width(245)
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
                    "message #nearby...".to_string(),
                    None,
                )
            }
            ActiveRoom::Direct(pid) => {
                let peer = self.peers.get(&pid);
                let name = peer
                    .map(|pr| pr.nickname.clone())
                    .unwrap_or_else(|| pid.short());
                let (state_text, state_color) = match peer {
                    Some(pr) if pr.online => (
                        format!("e2ee | {}dBm", pr.rssi.unwrap_or(-55)),
                        p.ok,
                    ),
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
                    format!("encrypted dm to @{name}..."),
                    peer,
                )
            }
        };

        let header_bar = container(header)
            .width(Length::Fill)
            .padding([6, 12])
            .style(box_style(p.bg_bar, None));

        let mut pane = column![header_bar, horizontal_rule(1)];

        if let Some(err) = &self.status_banner {
            pane = pane
                .push(
                    container(text(format!("! {err}")).size(12).color(p.err))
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

        // IRC / TUI log feed
        let mut feed = column![].spacing(4).padding([10, 12]);
        if messages.is_empty() {
            let empty_hint = match self.active_room {
                ActiveRoom::Nearby => "-- no messages yet in #nearby. type below to broadcast.",
                ActiveRoom::Direct(_) => {
                    "-- no messages yet. dms are e2ee and queue automatically if peer is offline."
                }
            };
            feed = feed.push(text(empty_hint).size(12).color(p.text_muted));
        } else {
            for msg in messages {
                feed = feed.push(self.view_log_line(p, msg));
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

        // TUI prompt input bar
        let prompt_bar = container(
            row![
                text(">").size(13).color(p.accent),
                text_input(&placeholder, &self.composer)
                    .on_input(Message::ComposerChanged)
                    .on_submit(Message::SendMessage)
                    .padding([6, 4])
                    .size(13)
                    .style(tui_bare_input_style(p)),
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

        pane = pane
            .push(scroll_feed)
            .push(typing_line)
            .push(horizontal_rule(1))
            .push(prompt_bar);

        container(pane)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(box_style(p.bg_pane, Some(p.border)))
            .into()
    }

    fn view_log_line<'a>(&self, p: Palette, msg: &'a StoredMessage) -> Element<'a, Message> {
        let time_str = format_timestamp(msg.timestamp_ms);
        let (nick, nick_color) = if msg.is_outgoing {
            (format!("<{}>", self.my_nickname), p.self_nick)
        } else {
            (format!("<{}>", msg.sender_name), p.peer_nick)
        };

        let mut line = row![
            text(time_str).size(12).color(p.text_muted),
            text(nick).size(12).color(nick_color),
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

        container(line).width(Length::Fill).padding([2, 0]).into()
    }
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
