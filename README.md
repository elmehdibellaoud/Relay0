# Relay0

Relay0 is an offline desktop messaging app written in Rust that communicates over Bluetooth Low Energy without requiring OS-level Bluetooth pairing.

## What it does

- **Direct messages (E2EE)**: 1-on-1 messages are encrypted with ephemeral + static X25519 key agreement and ChaCha20-Poly1305. Each peer pair gets a 12-digit safety code for out-of-band key verification.
- **Nearby room (`#nearby`)**: Public local broadcast channel signed with Ed25519 so senders cannot spoof identities.
- **Offline outbox**: Direct messages sent while a peer is out of range stay queued in local SQLite and send automatically once the peer comes back in range, updating status once a signed delivery acknowledgement arrives.
- **No OS pairing**: Both peers advertise and scan for a shared custom BLE GATT service (`52454c41-5930-424c-4500-000000000001`) using unbonded GATT writes and notifications.
- **Lightweight native UI**: Built with `iced` in a flat, monospace TUI-style layout (dark by default, with a light toggle).

## Platform support

- **Linux**: Native BlueZ backend via `zbus` (pure Rust D-Bus, no `dbus-devel` required).
- **Windows**: Native WinRT BLE backend via the `windows` crate (`GattServiceProvider` + `BluetoothLEAdvertisementWatcher`).
- **macOS**: CoreBluetooth transport scaffold is in place (`crates/relay0-transport/src/macos_corebt.rs`), not wired yet.

## Running prebuilt releases

Download the latest archive from the Releases page:

- **Linux**: Extract `relay0-v*-linux-x86_64.tar.gz` and run `./relay0`.
- **Windows**: Extract `relay0-v*-windows-x86_64.zip` and run `relay0.exe`.

Keep Bluetooth enabled on both machines and do not pair them in OS settings. On first launch, choose a display handle and Relay0 will start scanning and advertising automatically.

On Linux, make sure `bluetoothd` is running (`systemctl status bluetooth`). Some adapters/distros require `Experimental = true` under `[General]` in `/etc/bluetooth/main.conf` for BLE GATT peripheral advertising.

## Building from source

Requires a stable Rust toolchain.

```bash
cargo build -p relay0-app --release
cargo test --workspace
```

### Testing locally on a single machine

Use `--mock` to run multiple windows over a local virtual BLE radio bus (`127.0.0.1:49049`) with real BLE MTU chunking:

```bash
cargo run -p relay0-app -- --mock --profile alice
cargo run -p relay0-app -- --mock --profile bob
```

### CLI options

- `--profile <name>`: Store identity and SQLite history in a separate database file (`relay0-<name>.db`).
- `--nickname <name>`: Set the display handle on launch.
- `--ble`: Force native OS Bluetooth transport.
- `--mock`: Force the local virtual BLE bus.
- `--hub-addr <addr>`: Override the virtual radio bus address (default `127.0.0.1:49049`).

Without `--ble` or `--mock`, Relay0 tries native Bluetooth first and falls back to the local virtual bus if no adapter is available.

## Workspace layout

- `crates/relay0-protocol`: Binary wire format (`postcard`), BLE chunking/reassembly, and shared GATT UUIDs.
- `crates/relay0-crypto`: Persistent Ed25519/X25519 identity, DM encryption, broadcast/ACK signing, and safety codes.
- `crates/relay0-storage`: Bundled SQLite storage for identity, known peers, message history, and the DM outbox.
- `crates/relay0-transport`: Transport trait plus Linux BlueZ, Windows WinRT, macOS scaffold, and local mock backends.
- `crates/relay0-app`: Background messaging engine and `iced` desktop interface.

## License

MIT
