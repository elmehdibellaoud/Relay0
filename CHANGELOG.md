# Changelog

All notable changes to Relay0 are documented in this file.

## [0.2.0] - 2026-12-18

### Added
- **BLE file sharing (up to 5 MB)**:
  - Send files via the `[file]` OS picker button, dragging and dropping onto the Relay0 window, or typing `/send <path>` in the prompt.
  - Receivers get an inline `[FILE OFFER]` prompt with `[accept]` and `[decline]` actions before any chunks stream; accepted files are verified with SHA-256 and saved into `Downloads/Relay0` without overwriting existing files.
  - Windowed ACK chunk streaming with automatic retry and live ASCII progress bars (`[########--------] 50%`).
  - File names and file chunks are AEAD-encrypted end-to-end in DMs (double-DH X25519 + ChaCha20-Poly1305) and in stealth channels (room key + ChaCha20-Poly1305), and Ed25519-signed in `#nearby`.
- **Stealth passphrase-protected `#channels`**:
  - Join or create local encrypted rooms via `[+join]` in the sidebar or `/join <#room> <passphrase>` (leave via `[leave]` or `/leave`).
  - Room keys and opaque 128-bit room tags are derived with Argon2id + HKDF-SHA256 so outsiders sniffing Bluetooth traffic cannot see room names or passphrases.
  - Channel messages carry an inner Ed25519 signature so members inside a shared room cannot spoof each other.
  - Joined channels and history persist in local SQLite (`channels` table).
- **Message replies across all rooms**:
  - Click any message in DMs, `#nearby`, or `#channels` to quote it above the prompt, with `[esc]` to cancel.
  - Replied messages render inline quotes (`|-> <nick> ...`) and preserve reply links in SQLite (with automatic non-destructive migration for existing `v0.1.x` databases).

## [0.1.1] - 2026-12-17

### Fixed
- Statically linked the Windows MSVC C runtime (`+crt-static`) in `.cargo/config.toml` so `relay0.exe` runs standalone without requiring `VCRUNTIME140.dll` or the Visual C++ Redistributable.
- Removed redundant `.sha256` release assets now that GitHub displays inline SHA-256 digests.

## [0.1.0] - 2026-12-17

### Added
- Initial cross-platform release with Linux BlueZ (`zbus`) and Windows WinRT dual-role BLE GATT transports (no OS Bluetooth pairing required).
- Persistent Ed25519/X25519 local identity, 0-RTT end-to-end encrypted DMs (double-DH X25519 + HKDF-SHA256 + ChaCha20-Poly1305), Ed25519-signed `#nearby` broadcasts, and 12-digit safety codes.
- Bundled SQLite history and persistent DM outbox with automatic delivery retry when peers come back in range.
- Monospace TUI-style desktop interface built with `iced` (dark by default, light toggle) and a `--mock` virtual BLE bus for local multi-window testing.
