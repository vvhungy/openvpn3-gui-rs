# openvpn3-gui-rs

A system tray GUI for [OpenVPN3 Linux](https://github.com/OpenVPN/openvpn3-linux), written in Rust with GTK4.

## Features

- System tray icon showing aggregate connection status
- Connect / disconnect / pause / resume / restart / reconnect sessions from the tray menu
- Import and remove VPN profiles from `.ovpn` files via a file chooser
- Username/password, OTP/challenge, and browser-redirect authentication dialogs
- Saved credentials via the system keyring (Secret Service) — per-configuration (keyed on the config's unique D-Bus path), optional, forgettable per-config or globally
- Launch on login (XDG autostart toggle in Preferences)
- Auto-connect on startup: most-recent session, a specific profile, or disabled
- Desktop notifications on status changes (grouped per connection, deduplicated)
- When a session drops unexpectedly: a prompt to reconnect, or automatic reconnect (Preferences → General), which asks after 3 failed attempts in a row
- Optional restart of the VPN when the network changes, e.g. another Wi-Fi or back from sleep (Preferences → General, off by default)
- Connection-stall detection — flags an idle tunnel in the tray menu and icon when traffic stops flowing, and reconnects it if auto-reconnect is on
- Kill-switch — block all non-VPN traffic via nftables when a tunnel drops (requires the `openvpn3-killswitch-helper` package); always-visible state row (🔒/🔓) in the tray menu, with **Unblock Internet** while traffic is blocked and no VPN is connected; lock indicator (🔒) in the session menu label when active; rules that another program removes are restored, with a notification; notifications on rule apply (persistent) and removal; tray row, notification and Preferences hint when the helper is not installed, and protection without a new connect once it is; quit confirmation warns before removing rules
- Split tunneling — exempt specific networks from the VPN tunnel so they route over the local connection (requires the `openvpn3-killswitch-helper` package); configure bypass CIDRs in the Preferences Routing tab with per-entry enable/disable checkboxes (toggle a row off to suspend it without losing the CIDR); always-visible state row (🌐) in the tray menu showing active count or what failed; routes renewed when the network changes, and tried again after a failure; notifications on route apply and failure; symmetric IPv4/IPv6 routing with MSS clamping. **Note:** bypass operates on destination IPs only — DNS lookups still follow your system resolver (commonly the VPN's pushed DNS), so the query name may leak even when the connection bypasses the tunnel. See `docs/split-tunneling.md` for the resolver-path details.
- First-run help notification when the OpenVPN3 backend cannot be reached
- Automatic recovery when the OpenVPN3 service restarts
- Tabbed session log viewer — live tail of OpenVPN3 backend log messages, one tab per profile; per-tab search (case-insensitive substring), log-level filter (All / Warn+ / Error only), copy-to-clipboard (filter-aware), persistent window size
- Tabbed Preferences dialog (General / Security / Routing): startup behaviour, notifications, menu update interval, connection timeout, stall threshold, restart on network change, kill-switch with nested warn-on-disconnect, split-tunneling bypass CIDR editor with per-entry enable/disable, credential management, log level
- DEB, RPM, and AUR packaging (separate `openvpn3-killswitch-helper` package for the privileged firewall helper)

## Requirements

- **OpenVPN3 Linux** — the D-Bus services must be installed and running
- **GTK4** — `libgtk-4-dev` / `gtk4-devel` (to build)
- **libadwaita** — `libadwaita-1-dev` / `libadwaita-devel` (to build)
- **Rust** — 1.85 or later (`rustup.rs`)

> **Note:** D-Bus and the Secret Service are reached through pure-Rust crates (`zbus`,
> `oo7`), so the libdbus and libsecret development packages are not needed.

## Build from source

```bash
git clone https://github.com/vvhungy/openvpn3-gui-rs.git
cd openvpn3-gui-rs
cargo build --release
```

## Install

```bash
# System-wide (requires sudo)
sudo make install

# Current user only
make install-local
```

This installs the binary, icons, desktop entry, GSettings schema, and metainfo.

To remove it again, turn off **Launch on login** in Preferences, then use
`sudo make uninstall` or `make uninstall-local`. Your settings and saved credentials
are kept.

## Packaging

```bash
make deb   # Debian/Ubuntu — requires cargo-deb
make rpm   # Fedora/RHEL  — requires cargo-generate-rpm
```

AUR `PKGBUILD` is in `pkg/aur/`.

## Usage

Launch `openvpn3-gui-rs` from your application menu or run it directly. It
appears in the system tray. Left- or right-click the tray icon to open the
menu.

**Per-session submenu** (shown when a session is active):

| Action | Available when |
|--------|---------------|
| Pause | Connected |
| Resume | Paused |
| Restart | Connected or Paused |
| Disconnect | Always |
| Reconnect | Disconnected or error state |

**Per-config submenu** (shown when no active session for that config):

| Action | Description |
|--------|-------------|
| Connect | Start a new VPN session |
| Forget Credentials | Delete saved username/password for this config (config kept) |
| Remove | Delete the imported configuration |

**Top-level menu:**

- **🔒/🔓 Kill-switch: On/Off** — always-visible state row (insensitive; toggle in Preferences)
- **🌐 Split tunnel: Off / N networks / Apply failed / Could not be turned off** — always-visible state row (insensitive; configure in Preferences → Routing)
- **View Logs** — tabbed log viewer with per-tab search, level filter, and copy (always visible)
- **Import Config...** — pick a `.ovpn` file to import into OpenVPN3
- **Preferences...** — tabbed dialog (General: startup, notifications, intervals, stall detection, log level; Security: kill-switch, warn-on-disconnect, credentials; Routing: split-tunneling bypass CIDR editor with per-entry enable/disable)
- **About** / **Quit**

## Command-line options

```
openvpn3-gui-rs [OPTIONS] [FILE]...

Arguments:
  [FILE]...                   VPN profiles to import

Options:
  -v, --verbose               Show debug-level log output, same as --debug
  -d, --debug                 Show debug-level log output
  -s, --silent                Only show errors
  -c, --clear-secret-storage  Remove all stored credentials on startup
```

## Logs

The app logs what happens to each session (connect, pause, resume, status
changes, disconnect) to standard output. Started from the application menu or at
login, that goes to the system journal:

```
journalctl --user -b _COMM=openvpn3-gui-rs
```

How much is logged is set in **Preferences → General → Log level** and applies
right away. `--debug` and `--silent` take its place for one run, and the
`RUST_LOG` environment variable (e.g. `RUST_LOG=warn`) that of both.

Passwords, codes and sign-in addresses are left out, but profile names are not:
check the text before you share it. **View Logs** shows OpenVPN3's own messages.

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
