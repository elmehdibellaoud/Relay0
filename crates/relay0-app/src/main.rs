#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

mod engine;
mod theme;
mod ui;

use clap::Parser;
use relay0_transport::{TransportMode, DEFAULT_MOCK_HUB_ADDR};
use tracing_subscriber::EnvFilter;
use ui::{BootConfig, Relay0App};

/// Relay0 — Fast, lightweight, zero-pairing offline Bluetooth messaging.
#[derive(Debug, Parser)]
#[command(name = "relay0", version, about)]
struct Cli {
    /// Optional profile name (creates a separate local identity & SQLite DB, e.g. `--profile alice`).
    #[arg(long)]
    profile: Option<String>,

    /// Optional display nickname to set on launch (skips first-run onboarding if profile is new).
    #[arg(long)]
    nickname: Option<String>,

    /// Force the local virtual BLE radio bus (ideal for testing 2+ windows on one machine).
    #[arg(long, conflicts_with = "ble")]
    mock: bool,

    /// Force native OS BLE GATT transport (BlueZ on Linux, WinRT on Windows, CoreBluetooth on macOS).
    #[arg(long, conflicts_with = "mock")]
    ble: bool,

    /// Localhost address for the virtual BLE radio hub when using mock or auto-fallback mode.
    #[arg(long, default_value = DEFAULT_MOCK_HUB_ADDR)]
    hub_addr: String,
}

fn main() -> iced::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("relay0=info")),
        )
        .init();

    let cli = Cli::parse();

    let transport_mode = if cli.mock {
        TransportMode::Mock {
            hub_addr: cli.hub_addr,
        }
    } else if cli.ble {
        TransportMode::Ble
    } else {
        TransportMode::Auto {
            hub_addr: cli.hub_addr,
        }
    };

    let boot = BootConfig {
        profile_arg: cli.profile,
        nickname_override: cli.nickname,
        transport_mode,
    };

    iced::application(Relay0App::title, Relay0App::update, Relay0App::view)
        .subscription(Relay0App::subscription)
        .theme(Relay0App::theme)
        .default_font(iced::Font::MONOSPACE)
        .window_size((980.0, 640.0))
        .run_with(move || Relay0App::new(boot))
}
