# VPN Authentication Flow

Based on OpenVPN3 D-Bus protocol. Three entry points, all server-driven.

---

## A. Initial Credentials (pre-connect)

```
Server sends:  StatusChange(major=2/Connection, minor=4/CfgRequireUser, "Username/password credentials needed")
               or StatusChange(major=3/Session, minor=20/SessAuthUserpass, "...")

    status_handler checks needs_credentials() OR needs_user_input()
    │
    ├─► request_credentials()
    │     ├─► UserInputQueueGetTypeGroup() → get (type, group) pairs
    │     ├─► For each: UserInputQueueCheck() → UserInputQueueFetch() → collect slots
    │     │   (username, password, static_challenge — all presented at once)
    │     ├─► Show credentials dialog with all fields
    │     └─► On submit:
    │           ├─► UserInputProvide() for each slot
    │           │   ├─ OK → next slot
    │           │   └─ ERROR "invalid-input" (empty value)
    │           │       └─► show error notification, re-show credentials dialog
    │           ├─► Ready()
    │           │   ├─ OK → Connect() → done, wait for StatusChange
    │           │   └─ ERROR → wait for server signal
    │           └─► Connect()
    │               └─ server sends one of:
    │                   ├─ StatusChange(2, 7/ConnConnected) → ✅ connected
    │                   ├─ StatusChange(2, 11/ConnAuthFailed) → ❌ wrong credentials
    │                   │   └─ status_handler disconnects + shows notification
    │                   └─ StatusChange(2, 4/CfgRequireUser) → dynamic challenge
    │                       └─ see flow B
```

---

## B. Dynamic Challenge (post-connect, during connection)

```
Server sends:  StatusChange(major=2/Connection, minor=4/CfgRequireUser, "Dynamic Challenge")
               + AttentionRequired(type=1, group=5/CHALLENGE_DYNAMIC, "challenge text")

    status_handler checks needs_user_input()
    │
    ├─► UserInputQueueGetTypeGroup() → check (type, group) pairs
    │   └─ type=1, any group from 1 to 6 → request_credentials()
    │
    └─► request_credentials() — the same window as in flow A
          ├─► Reads the slots, unlocks the keyring, then reads the slots again
          │   └─ all filled in meanwhile, or connected → no window
          ├─► Show the sign-in window with the server's challenge text
          └─► On submit:
                ├─► A field left empty → re-show the window, nothing sent
                ├─► UserInputProvide() for each slot
                │   ├─ ERROR "User input not required" → request_credentials() again
                │   └─ any other ERROR → "Sign-In Failed", or "The session … ended during
                │      sign-in" (credential_handler/problem.rs). Not "wrong password":
                │      the server says that with ConnAuthFailed only
                ├─► Ready()
                │   ├─ OK → Connect() → done
                │   └─ ERROR → wait for server signal
                └─► server sends one of:
                    ├─ StatusChange(2, 7/ConnConnected) → ✅ connected
                    ├─ StatusChange(2, 11/ConnAuthFailed) → ❌ auth failed
                    └─ StatusChange(2, 4/CfgRequireUser) → another challenge round
```

---

## C. URL Auth (web browser)

```
Server sends:  StatusChange(major=3/Session, minor=22/SessAuthUrl, "https://...")

    status_handler checks needs_url_auth()
    │
    └─► Show notification + open URL in browser
        (user completes auth in browser, server proceeds automatically)
```

---

## Error Code Summary

| D-Bus Error / StatusChange | Meaning | Action |
|---|---|---|
| `UserInputProvide` → `invalid-input` | Empty value for a required slot | Re-show dialog |
| `UserInputProvide` → `input-already-provided` | Slot already filled | Skip (shouldn't happen) |
| `StatusChange(2, 4)` CfgRequireUser | Server needs user input | Query queue, dispatch by group |
| `StatusChange(3, 20)` SessAuthUserpass | Credentials needed (initial) | Show credentials dialog |
| `StatusChange(2, 11)` ConnAuthFailed | Wrong credentials | Disconnect + notify |
| `StatusChange(2, 7)` ConnConnected | Success | Clear attempt counter |
| `Ready()` error | Not all slots filled yet | Wait for server signal or re-query queue |

---

## ClientAttentionGroup Values (from OpenVPN3 source)

| Group | Value | Meaning |
|---|---|---|
| USER_PASSWORD | 1 | Username/password fields |
| HTTP_PROXY_CREDS | 2 | HTTP proxy credentials |
| PK_PASSPHRASE | 3 | Private key passphrase |
| CHALLENGE_STATIC | 4 | Static challenge (pre-connect, in same batch as creds) |
| CHALLENGE_DYNAMIC | 5 | Dynamic challenge (post-connect, from VPN server) |
| CHALLENGE_AUTH_PENDING | 6 | CR_TEXT auth pending (modern OpenVPN protocol) |

> **Note:** All six groups open the same sign-in window, which has a field for every
> value the session waits for.

---

## Saved-credential surfaces (keyring)

Credentials are stored in the Secret Service keyring under the attribute
`config-id = <config D-Bus object path>` (NOT the display name — two configs can
share a name, which would cross-wipe). All three write/delete surfaces below key
on the path. Legacy pre-0.3.11 stores keyed on the name are migrated on read-miss
(best-effort; the legacy item is left intact if migration fails, so it is never lossy).

| Surface | Scope | Keying | Deletes | Result feedback |
|---|---|---|---|---|
| Tray ▸ config ▸ **Forget Credentials** | one config | path (`forget-<path>` singleton dialog) | `delete_for_config_async(path)` — config kept | info toast: n removed / none found; error toast on failure |
| Tray ▸ config ▸ **Remove** | one config | path | `delete_for_config_async(path)` in `remove_config`, **after** the D-Bus config is removed (orphan cleanup) | folded into the remove result notification |
| Preferences ▸ Security ▸ **Clear all saved credentials** | **all** configs | n/a (global) | `clear_all_async()` | info toast: n removed / none found; error toast on failure |
| Credential dialog ▸ **Remember** checkbox (per submit) | one config | path (`cred_key = config_path`) | `set_async(path, label)` on remember; `delete_async(path, label)` on un-remember | save-failure toast (classified locked vs generic), at most once per submit |
| Startup `--clear-secret-storage` | **all** configs | n/a (global) | `clear_all_async()` | none (silent) |

**Auth-retry budget** (`CREDENTIAL_ATTEMPTS`) is keyed on the same config path
(same dup-name isolation), cleared on `ConnConnected` for that path only. See
`credential_handler/retry.rs`.

No gaps identified post-Forget: every credential-writing surface has a matching
forget/remove surface, all keyed on the path.
