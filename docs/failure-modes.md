# Connect-time failure modes

State x behaviour matrix: rows are failure modes a user can actually hit;
columns are user-visible surfaces. Cells describe what the current code
produces. **Fixed in S24** marks issues closed this sprint.

## Matrix

| # | Failure mode | Tray icon | Tray menu label | Notification | Dialog | Log | Fixed? |
|---|---|---|---|---|---|---|---|
| 1 | KS device_name empty on connected session | unchanged | unchanged (lock icon shown) | **S24**: now falls through to "helper missing" path instead of claiming success | — | warn | **Yes** |
| 2 | KS connected_to address empty | unchanged | unchanged (lock icon shown) | **S24**: same as #1 | — | warn | **Yes** |
| 3 | KS apply_kill_switch D-Bus error | unchanged | unchanged | **S24**: error notification "Kill-Switch Failed" | — | warn | **Yes** |
| 4 | KS helper package not installed | unchanged | "Kill-switch: Helper not installed" until it is; the rules are then loaded with the next statistics refresh | "Helper Not Installed", once until something else is said about the kill-switch, whatever "Show desktop notifications" says | — | warn | **Yes** |
| 5 | KS startup re-apply fails for pre-connected session | unchanged | unchanged | **S25**: error notification "Kill-Switch Re-Apply Failed" | — | warn | **Yes** |
| 6 | Manager version below minimum | unchanged | unchanged | none | — | error | No (S25) |
| 7 | Helper version below minimum | unchanged | unchanged | none | — | warn | No (S25) |
| 8 | setup_signal_handlers fails | unchanged | unchanged | **S24**: error notification "Status Monitoring Failed" | — | error | **Yes** |
| 9 | D-Bus init fails 10x on startup | unchanged | unchanged | "OpenVPN3 Service Not Running" with Preferences/Don't Show Again | — | error | — |
| 10 | Connect D-Bus call fails | unchanged | unchanged | "Connection Failed" error notification | — | error | — |
| 11 | Reconnect D-Bus call fails | unchanged | unchanged | "Reconnect Failed" error notification | — | error | — |
| 12 | A running session asks for something, and can't be asked what, or the app has no window for it (PKCS#11) | unchanged | unchanged | same as #24, or "Sign-In Not Supported" | none | error | **Yes** |
| 13 | Disconnect/Pause/Resume/Restart D-Bus call fails | unchanged | unchanged | **S25**: per-action error notification ("Disconnect/Pause/Resume/Restart Failed") | — | error | **Yes** |
| 14 | Unexpected disconnect + warn setting disabled | unchanged | unchanged | none | — | — | By design |
| 15 | Unexpected disconnect + warn setting enabled | changes via signal | session removed after 3s | persistent reconnect notification with Reconnect/Dismiss | — | — | — |
| 16 | Connection timeout exceeded | loading icon persists | "Connecting…" | "Still Connecting" info notification | — | — | — |
| 17 | Bad credentials | changes via signal | unchanged | "Authentication Failed" persistent | credential dialog shown first | — | — |
| 18 | refresh_configs fails (config manager unreachable) | unchanged | stale config list | none | — | error | No (S25) |
| 19 | Service restart re-init fails after 5 attempts | unchanged | stale state | none | — | warn | No (S25) |
| 20 | Server ends the session (e.g. it expired while paused); OpenVPN3 keeps the dead session and refuses to connect the profile again | changes via signal | session removed after 3s | same as #14/#15 once the app has closed the dead session | — | info | **Yes** |
| 21 | Auto-reconnect: attempts end before the VPN is up, and OpenVPN3 gives no reason | changes via signal | session removed after 3s | after 3 in a row "VPN Not Connected" with Reconnect/Dismiss, whatever the warn setting; the kill-switch stays on. Counted anew once the VPN was up, or the user connects or dismisses | — | warn | **Yes** |
| 22 | Split tunneling: routes can't be applied, e.g. the helper is gone | unchanged | "Split tunnel: Apply failed" | "Split Tunneling Apply Failed", once; tried again with every statistics refresh. If only the kill-switch rules are behind the list: "Firewall rules could not be updated", once | — | warn | **Yes** |
| 23 | Split tunneling: routes can't be removed | unchanged | "Split tunnel: Could not be turned off" until they are; tried again with every statistics refresh | none | — | warn | **Yes** |
| 24 | The sign-in can't be sent, or the session can't be asked what it wants | unchanged | unchanged | "Sign-In Failed", without a cause as none is known | none | error | **Yes** |

## Fixes applied Sprint 24

### #1, #2 — KS false-positive on empty tun/server info

`killswitch_glue.rs`: `apply_kill_switch()` returned `Ok(true)` when
`device_name` or `server_ip` was empty, causing the caller to mark
`kill_switch_active = true` and show "Kill-Switch Active" notification.
Changed to return `Ok(false)`, which routes to the "helper missing" path
instead of falsely claiming success.

### #3 — KS apply D-Bus error silent

`killswitch_glue.rs`: `on_connected()` match arm `Err(e)` only logged a
warning. Added `show_error_notification("Kill-Switch Failed", …)` so the
user is informed that firewall rules were not applied.

### #8 — Signal handler setup failure silent

`application.rs`: `setup_signal_handlers()` failure left the app running
with no status update capability. Added `show_error_notification(
"Status Monitoring Failed", …)` explaining the degraded state.

## Fixes applied Sprint 25

### #5 — KS startup re-apply silent

`dbus_init.rs`: Err arm of `apply_kill_switch` re-apply loop only emitted
`warn!`. Added `show_error_notification("Kill-Switch Re-Apply Failed", …)`
so cold-start failure (KS rules not re-installed for a session that was
already connected when the GUI restarted) surfaces visibly. Security
gap — previously the user saw the lock icon (set later by S24 #1/#2
guards) but no signal that the rules failed to land.

### #13 — Disconnect/Pause/Resume/Restart silent

`actions.rs`: four `TrayAction` Err arms (`Disconnect`, `Pause`, `Resume`,
`Restart`) only logged `error!`. Added per-action `show_error_notification`
with action-named title ("Disconnect Failed" / "Pause Failed" / "Resume
Failed" / "Restart Failed") and the underlying error message. Removes the
"clicked menu, nothing happened" UX where the StatusChange signal usually
arrives shortly after and corrects state — but on actual D-Bus failure
the user had no feedback.

## Won't fix (rationale recorded, S26 closeout)

Reviewed in S26 T3 after carrying as "deferred" for two sprints. Decisions
recorded per cell; rationale stable enough to close. Trigger for revisit:
any of these surfaces in a real user report → re-open as a numbered task
in the sprint that picks it up. Until then these are closed, not deferred.

- **#6, #7** Version checks (manager + helper). Log-only mismatch is
  acceptable: app degrades gracefully, the version probe is informational
  by design, and the warning is in the journal. Notification
  would add UX noise without an actionable recovery step (users can't
  hot-upgrade openvpn3 from the tray).
- **#18** `refresh_configs` failure produces a stale config list that
  self-corrects on the next poll (existing behaviour). Adding a transient
  notification would fire repeatedly during routine D-Bus restarts.
- **#19** Service restart re-init failure is rare and the user can restart
  the app. Normal service restart is already covered by the existing
  recovery path.

