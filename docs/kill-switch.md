# Kill-Switch

Two-layer system for protecting user traffic when a VPN tunnel drops:

1. **Notification layer** (Sprint 15) — persistent critical notification on
   unexpected disconnect with Reconnect/Dismiss actions.
2. **Firewall enforcement layer** (Sprint 16) — nftables rules managed by a
   privileged D-Bus helper that block all non-VPN traffic.

## Architecture

```
┌─────────┐   system D-Bus   ┌──────────────────────┐   nft   ┌─────────┐
│   GUI    │ ──────────────►  │  helper (root)        │ ──────► │ kernel  │
│ (user)   │  AddRules /      │  net.openvpn.v3.      │         │ nftables │
│          │  RemoveRules     │  killswitch           │         │         │
└─────────┘                  └──────────────────────┘         └─────────┘
     │                               │
     │  D-Bus name watcher           │  auto-cleanup on
     │  (watcher.rs)                 │  GUI crash
     └───────────────────────────────┘
```

### Helper (`helper/`)

A system D-Bus service running as root, activated on first call.

- **`service.rs`** — D-Bus interface with `ApplyRules`, `RefreshRules` and
  `RemoveRules` methods (plus `AddRules`, the single-tunnel form older GUIs call).
  Validates all inputs before generating nft rules.
- **`nft.rs`** — Pure nft rule generator. Produces nft scripts for a
  dedicated `inet openvpn3_killswitch` table.
- **`firewall.rs`**, **`routes.rs`** — Load and remove the rules and the bypass
  routes. Each makes one change at a time, and records which client it was for.
- **`watcher.rs`**, **`installed.rs`** — Wait for the GUI's D-Bus bus name to
  disappear (quit, crash, force-kill), then remove what is still installed for it.
  Rules or routes that a restarted GUI has replaced by then stay.
- **`system.rs`**, **`tool.rs`** — What the helper does to the system, and the time
  limit on every command. `order_tests.rs` puts a stand-in
  in its place and runs overlapping calls in every order.

### GUI proxy (`gui/src/dbus/killswitch.rs`)

zbus proxy with `CacheProperties::No`. Maintains a persistent system-bus
connection via `OnceCell` (ephemeral connections would trigger the helper's
name-watcher cleanup).

Graceful degradation: if the helper is not installed, proxy calls log a
single `warn!` and report "not installed" — a notification (see "Helper not
installed"), no error. If the helper is installed but the rules can't be applied, `add_rules`
returns an error and the GUI shows "Kill-Switch Failed", never "Active".

## Firewall rules

A dedicated `inet` table — `openvpn3_killswitch` — holds all rules. This
isolates them from ufw/firewalld and means cleanup is a single
`nft delete table` command.

**`ApplyRules(interfaces, vpn_server_ips, allow_lan)` emits:**

The table is global and drops whatever it doesn't list, so the GUI always passes
every connected VPN (`sync_kill_switch`), not just the one that changed. With a
helper older than 0.4.8 it falls back to `AddRules`, which protects one at a
time.

The script is an **atomic replace**: nft applies a whole `-f` input as one
transaction, so the script prepends an ensure-exists + teardown of any prior
table before rebuilding. This eliminates the no-enforcement window a separate
remove-then-add pair would leave on every re-apply (reconnect, mid-session
toggle, auto-reconnect). On first apply the teardown is a no-op.

```nft
add table inet openvpn3_killswitch          # ensure-exists so delete can't fail
delete table inet openvpn3_killswitch       # clear any prior sets/chains
table inet openvpn3_killswitch {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
        ip6 daddr ff02::/16 icmpv6 type { mld-listener-report, mld2-listener-report } accept
        ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept
        ip  daddr { <ipv4 server ips> } accept
        ip6 daddr { <ipv6 server ips> } accept    # only if list non-empty
        ip  daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept    # if allow-lan
        ip6 daddr { fe80::/10, fc00::/7 } accept  # if allow-lan
        oifname "<interface>" accept              # one line per tunnel
    }
}
```

**`RemoveRules()` emits:**

```nft
add table inet openvpn3_killswitch
delete table inet openvpn3_killswitch
```

(idempotent — the first line makes the delete succeed without a table, so any
error is real. It is reported, and the GUI warns that traffic may stay blocked)

### Why each base rule

| Rule | Reason |
|------|--------|
| `oifname lo accept` | Local resolver stubs, dbus, X11 — break without this |
| `icmpv6 type { nd-… }`, `mld…`, `udp dport 547` | What IPv6 needs to stay connected to the local network: finding its neighbours, the router among them, and renewing the address by DHCPv6. Without it a server reached over IPv6 is lost once one of them expires. The system sends these on the local network only |
| `ip daddr { server_ips }` | Carries the tunnel itself, and lets reconnect attempts reach the gateway after a drop |
| `oifname "<interface>"` | The actual tunneled traffic |

There is deliberately no `ct state established,related accept`. It applies to any
interface, so a connection opened before the VPN, which stalls while the tunnel is
up, carried on over the physical network once the tunnel was lost. The cost is that
replies to connections coming in from outside the LAN are blocked too, and those
from the LAN with "Allow LAN" off. "Allow LAN" covers the private ranges of IPv4 and
IPv6. A device that is addressed by a public IPv6 address is blocked even if it is on
the same network: the rules can't tell it from one on the internet.

## Settings

| Key | Type | Default | Purpose |
|-----|------|---------|---------|
| `enable-kill-switch` | bool | `false` | Master toggle. When true, firewall rules are applied on connect. |
| `kill-switch-allow-lan` | bool | `true` | Allow traffic to private addresses (IPv4 and IPv6) through the firewall. |
| `kill-switch-block-during-pause` | bool | `false` | Keep rules applied during Pause. `false` = remove on pause, re-apply on resume. |
| `warn-on-unexpected-disconnect` | bool | `true` | Show persistent notification on unexpected tunnel drop. |

Enabling the kill-switch forces `warn-on-unexpected-disconnect=true` and
greys out that checkbox (the notification is the user's escape hatch when
rules are applied and the tunnel drops).

## Preferences UI

```
Security
─────────────────────────────────────
☑ Warn on unexpected disconnect       (greyed out if kill-switch on)
☑ Enable kill-switch
   ☐ Allow LAN connections during VPN
   ☐ Block traffic when VPN is paused
[Clear Saved Credentials...]
```

## Behaviour

### On connect

When `enable-kill-switch=true` and a session transitions to `ConnConnected`:

1. Query `Session.device_name` and `Session.connected_to` via D-Bus.
2. Do so for every connected session, then call
   `killswitch::add_rules(device_names, server_ips, allow_lan)`.
3. Helper has replace semantics — re-firing on Reconnect is safe.

The rules are therefore loaded *after* the VPN is up, because they need the
tunnel's interface and server address. Bypass routes go first, since loading the
rules writes the bypass list into them. Until then traffic is not blocked: the
kill-switch guards against losing a VPN, not against going online without one.
Reconnecting after a drop has no such gap, as the old rules stand until the new
ones replace them in one step.

### On expected disconnect (user clicks Disconnect)

1. Session path added to `USER_DISCONNECTED` set before `Disconnect()` D-Bus call.
2. `SessDestroyed` handler calls `killswitch::remove_rules()`.
3. Table deleted, internet restored.

### On unexpected drop

1. Rules stay applied — internet blocked.
2. Persistent critical notification fires with Reconnect and Dismiss actions,
   whatever `warn-on-unexpected-disconnect` says. GNOME shows one banner at a time
   and keeps a critical one until it is closed, so the "Active" and split-tunnel
   toasts are withdrawn first, and connection errors are not critical meanwhile.
   In the notification list its buttons are folded away, so a click on the
   notification itself opens a window (`dialogs/drop.rs`) with the same choice.
   Closing that window decides nothing.
3. **Reconnect** — new tunnel establishes, `add_rules` re-fires on connect,
   helper replaces existing rules.
4. **Dismiss** — releases the rules, internet restored. Decided from the sessions
   up at that moment (`dismiss_drop`): if another protected tunnel is connected,
   the rules are rebound to it instead.
5. The tray menu shows "Kill-switch: Blocking all traffic" with **Unblock
   Internet**, which does the same as Dismiss, for as long as the rules are up and
   no VPN is connected. A notification can be closed or dropped by the desktop.

Until then nothing but turning the kill-switch off or quitting lifts the block, and
quitting asks first.
Closing the sign-in window of a reconnect only ends that attempt, and asks again
with Reconnect/Dismiss. So does a reconnect that fails to start. The OpenVPN3
sessions service exits by itself after a few idle minutes; that changes nothing.

### When something else removes the rules

Anything that runs as root can do that: `nft flush ruleset`, another firewall that
starts, a helper that ends. With every statistics refresh (`stats-refresh-interval`)
the GUI calls `RefreshRules`, for as long as the rules should be up, also without a VPN
(`status_handler/rules_check.rs`). The helper compares the table with what it read back
right after loading it, and loads it again if it is gone or differs in any way. A helper
that has started since says that it knows of no rules, and the GUI loads them again: for
the VPNs that are up or, without any, the last ones. So it does after a load that failed
while older rules were up. What the GUI keeps up is what it last wanted to load; that
ends before the rules are removed, so a removal that fails doesn't bring them back. If
the rules can't be reloaded when one of several VPNs ends or pauses, the ones from
before stay up until a check has loaded the new ones.

If the very first rules for a VPN can't be loaded, they are tried again for as long as a
VPN is up. A VPN whose tunnel couldn't be read is missing in the rules, so its traffic is
blocked; it is added as soon as a check can read it.

- **Restored** — a persistent notification says that traffic may have leaked. If it keeps
  happening, the user is told again only after the rules have stayed up for 10 minutes.
- **Not possible** — the tray shows "Kill-switch: Not working", a persistent
  notification says so, and it is tried again with every refresh. This is also shown if
  the helper is gone and two refreshes in a row can't start it. If no VPN is up, the
  question from an unexpected drop is withdrawn, because it says that everything is
  blocked; Connect and Unblock Internet are in the tray menu.
- **Can't be told** — nothing changes; the GUI logs it once.

Both notifications are shown even with "Show desktop notifications" off, as they are about
missing protection. "Active" and "Inactive" follow that setting.

Restored without asking, because protection ends only on the user's decision, and nobody
may be looking. So `nft flush ruleset` doesn't get a blocked user back online for long;
Unblock Internet does.

The gap of up to one refresh interval remains. nftables could close it with a table that
only its owner may change (`flags owner`), but the owner has to stay connected to the
kernel, and the helper runs `nft` for each change.

### When one of several VPNs ends

The rules are one table for all VPNs. They stay up for as long as another VPN needs them
(`tray/protection.rs`): one that is up, one that is protected and reconnecting, paused with
blocking on, or waiting for a sign-in, and a lost one that is on its way back as a new
session, by auto-reconnect or because the user chose Reconnect. The last known servers stay
allowed, so they can come back, and so does the server of a VPN paused without blocking.
Until then all traffic is blocked if no VPN is up, and Unblock Internet ends that.

A lost VPN that only waits for an answer to Reconnect/Dismiss doesn't count: it isn't
coming back by itself, and who disconnects the last VPN then wants to go on without.
Cancelling an attempt for another VPN that never came up releases nothing.

Rules that can't be removed are tried again with every statistics refresh.

### On pause

Controlled by `kill-switch-block-during-pause`:

- **`false` (default — user-friendly):** Rules are removed on Pause.
  Internet works normally while the VPN is paused. This creates a
  deliberate leak window during the pause — the user's traffic is not
  tunnelled and not blocked. Resume re-applies rules.
- **`true` (strict):** Rules stay applied during Pause. Internet remains
  blocked. The user must resume the VPN to restore connectivity.

### On resume

No explicit code needed. Resume transitions the session back to
`ConnConnected`, which triggers the existing `is_connected` branch in
`status_handler/mod.rs` → `apply_kill_switch` re-fires. Helper's replace
semantics make this idempotent.

### Mid-session toggle

Flipping the kill-switch checkbox in Preferences takes immediate effect:

- **ON** → rules applied for all currently-connected sessions.
- **OFF** → rules removed immediately.
- **Allow LAN or the bypass list changed while ON** → rules reloaded, also while
  everything is blocked. The bypass list goes to the helper first, since loading the
  rules writes that list into them. Bypass routes that are up follow it; without a VPN
  no new ones are set up.

### Cold start

If the GUI starts while a session is already connected:
`dbus_init.rs` re-fires the `is_connected` check, which applies rules if
the kill-switch setting is enabled. The same path re-pushes the enabled
bypass CIDRs and re-applies bypass routes when the filtered subset is
non-empty, then restores `tray.bypass_state` to `Active(N)` or `Failed`
to match helper state. No gap after GUI restart.

### Helper not installed

The bus is asked whether it could start the helper (`ListActivatableNames`): at startup,
when the kill-switch is turned on, and with every statistics refresh while it is on. If
not, the tray shows "Kill-switch: Helper not installed", also before a VPN is up. Once one
is up, a notification says so, even with "Show desktop notifications" off; not again with
the next connect, unless something else was said about the kill-switch meanwhile, but
again if the kill-switch is turned on in Preferences while a VPN is up. Normal VPN
operation continues, just without the firewall.

The regular check loads the rules for a VPN that is up without any, as soon as there is a
helper: nobody has to connect again after installing it.

A helper that is running when its package is removed runs on and keeps its rules, but the
app can't give it others. If some are needed, e.g. for a second VPN, the tray shows
"Kill-switch: Not working" until the package is installed again; the next check then loads
them.

## Failure modes

| Mode | Symptom | Detection |
|------|---------|-----------|
| `openvpn3-service` crashed | `SessDestroyed` signal, no prior `StatusChange` | `SessDestroyed` handler |
| Backend process killed (OOM, signal) | `StatusChange` → `ProcStopped`/`ProcKilled` then `SessDestroyed` | `status_handler/handlers.rs` error path → `disconnect_failed_session()` |
| Sessions service gone | Name owner lost on bus, all sessions with it (or none: idle exit) | `watch_service_restart()` in `app/service_watcher.rs` |
| Server ends the session (e.g. `SESSION_EXPIRED` on resume) | `StatusChange` → `ConnDisconnected`, then nothing: the backend exits, the session manager keeps the session | `app/leftover_sessions.rs` closes it after 3s, which brings on `SessDestroyed` |
| Network interface removed | `StatusChange` → `ConnDisconnected` with error message | `status_handler/mod.rs` disconnected path |
| User clicks Disconnect | `SessDestroyed` after explicit `Disconnect()` D-Bus call | `USER_DISCONNECTED` flag |

Only the last row is intentional. All others are "unexpected" and trigger
the kill-switch notification.

## Drop classification

The `USER_DISCONNECTED` global `HashSet<String>` in `session_ops.rs`
classifies disconnects:

**Set (user-initiated) before:**
- Tray "Disconnect" click → `disconnect_by_user()` in `session_ops.rs`

Two other markers cover sessions the app itself ends:
- `AUTH_RETRY_SESSIONS` — replaced by a new tunnel (wrong password, or connecting
  again while OpenVPN3 still holds the ended session); the firewall is left alone.
- `FAILED_SESSIONS` — the backend reported an error (connection failed, process
  killed/stopped, config error, too many auth failures), the user closed the
  sign-in window (`cancel_sign_in()`), or the app closed an ended session that
  OpenVPN3 kept. Never treated as a user disconnect.

**Consumed (checked + removed) in:**
- `SessDestroyed` handler → `signal_handlers.rs` (`classify_drop`)

| At `SessDestroyed` | Firewall | Follow-up |
|--------------------|----------|-----------|
| User disconnect | Released (or rebound to another protected session) | — |
| No marker, or failure of a tunnel that had been up | Kept | Auto-reconnect or Reconnect/Dismiss prompt; also a prompt after 3 attempts in a row that never came up (`lost_vpn.rs`) |
| Failure before connecting, rules from an earlier drop still up | Kept | Reconnect/Dismiss prompt, no auto-reconnect |
| Failure before connecting, no rules up | Nothing to keep | Error notification only |

## Packaging

The helper ships as a separate package (`openvpn3-killswitch-helper`) with:

- DEB + RPM packaging metadata.
- D-Bus system bus service file for activation.
- Access policy: users in the `netdev`, `sudo` or `wheel` group may invoke the helper.
  No polkit — uses D-Bus system policy instead (trusted-group model).
- GUI package `Recommends:` the helper — installs together but not required.

## Risks

- **Rule leakage on crash:** If the GUI crashes without removing rules,
  the user is locked out of the internet. Mitigation: the helper watches
  the GUI's D-Bus name and auto-removes rules if the name disappears.
- **The system bus restarts:** the helper loses its connection for good, so nothing
  reaches it any more. The rules stay: only the user ends the protection. To get back
  online, `sudo nft delete table inet openvpn3_killswitch`, or restart the computer.
- **Race condition on reconnect:** Old tunnel down, new tunnel not yet up.
  Rules from old tunnel may block the new connection attempt. Partial
  mitigation: the address of the server that was connected stays allowed. Other
  servers in the profile are not.
- **Split-tunnel coexistence (implemented):** kill-switch and split-tunnel
  share the `inet openvpn3_killswitch` table. The helper installs
  `bypass_set` / `bypass_set_v6` nft sets accepted before the catch-all
  drop, and per-entry enable/disable is filtered GUI-side
  (`settings::enabled_cidrs`) before reaching the helper. See
  [`split-tunneling.md`](split-tunneling.md).

## Locked design decisions

**Trusted-group over polkit:** polkit requires interactive authentication
(prompts for password), which doesn't work for a background tray app.
D-Bus system bus policy grants access to `netdev`/`sudo`/`wheel` group members
without interactive auth — same security model as NetworkManager.

**LAN access (configurable):** GSettings `kill-switch-allow-lan` (default
`true`). Most commercial kill-switches default permissive — users need
their printer/NAS to keep working. Trade-off: a malicious LAN host can
still receive metadata.

**IPv6:** match `vpn_server_ips` against both `ip` and `ip6` daddr.
For IPv4-only tunnels, `policy drop` on the `inet` output chain naturally
catches IPv6 leaks. No blanket "drop all IPv6" rule needed.

**DNS during reconnect window:** the rules hold only the addresses of the
connected servers, and make no exception for DNS, which would leak lookups. A
profile that names its server by hostname can therefore reconnect only if the
name still resolves: from cache, or through a LAN resolver with "Allow LAN" on.
Otherwise the reconnect fails and the user has to Dismiss first.

## Distro constraints

| Distro | Firewall backend | Notes |
|--------|-----------------|-------|
| Ubuntu 24.04+ | nftables (via ufw) | Direct nftables rules coexist with ufw |
| Debian 12+ | nftables | Straightforward |
| Fedora 40+ | firewalld (nftables backend) | Must use `firewall-cmd` or direct nft with `--direct` |

The helper uses nftables directly (not ufw/firewall-cmd wrappers) for
consistency. Coexistence with ufw is safe — nft rules are additive.
