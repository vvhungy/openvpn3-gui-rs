# Helper Call Order Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Helper calls that change split-tunnel routes run one at a time, and `cargo test` proves it by running the real sequences in every order.

**Architecture:** The route sequences move from `service.rs` to `routes.rs`, behind one async lock and a small `System` trait. The real `System` calls `bypass.rs`; the test one keeps the kernel state in memory and pauses around every step, so a hand-written explorer can run every order.

**Tech Stack:** Rust 2024, tokio (`sync`, `time` added), futures, zbus 5.

**Spec:** `docs/superpowers/specs/2026-12-29-helper-call-order-design.md`

## Global Constraints

- No new crate, no change to the D-Bus interface or to what the user sees.
- The firewall is removed first and never waits for the route lock.
- Shutdown waits at most 5 seconds for a running route call, then goes ahead.
- Reaching the limit on the number of orders is a failure, never a pass.
- No `println!`; every `#[allow]` says why; files under about 800 lines.

## Review Focus

1. A new app applies routes while the helper cleans up after the old one: the new routes stay.
2. The network changes from Wi-Fi to cable between two applies: both interfaces get their own original back.
3. A step of an apply fails halfway: `rp_filter` is not left loose, and routes that are up are recorded.
4. Removing the routes fails: they stay recorded, so the cleanup when the app leaves tries again.
5. A route call hangs at shutdown: the cleanup still happens.

---

### Task 1: Route sequences, lock and explorer

**Files:**
- Create: `helper/src/routes.rs` (sequences), `helper/src/routes/order_tests.rs` (fake system, explorer, cases)
- Modify: `helper/src/bypass.rs` (`set_rp_filter_loose`, `restore_rp_filter*`, `teardown_bypass_state` replaced by plain `read_rp_filter`, `write_rp_filter`), `helper/src/main.rs`, `helper/Cargo.toml`

**Interfaces (produces):**
- `trait System`: `teardown_routing`, `ensure_rt_tables_entry`, `capture_default_gateway`, `read_rp_filter(iface)`, `write_rp_filter(iface, value)`, `install_rules(cidrs)`, `populate_table(net)`, `flush_conntrack_scoped(cidrs)`; implemented by `Kernel`
- `Routes::set_cidrs(Vec<String>) -> usize` (previous length), `cidrs() -> Vec<String>`, `applied() -> bool`
- `Routes::apply(&self, sys, on_applied: impl FnOnce()) -> anyhow::Result<(Vec<String>, Vec<(String, String)>)>`; `on_applied` runs while the lock is held
- `Routes::remove(&self, sys, go_ahead: impl FnOnce() -> bool) -> anyhow::Result<()>`; `go_ahead` is asked once the lock is held
- `Routes::shut_down(&self, sys, give_up: impl Future<Output = ()>) -> anyhow::Result<()>`; an apply that comes later is refused

Decisions: the original is recorded before `rp_filter` is written, and taken back if the apply fails. `applied` is cleared only after the teardown succeeded.

- [x] Write the explorer and the cases from the spec, plus `without_a_shared_lock_the_original_is_lost`, which gives each call its own lock over the same record and requires a failure
- [x] Run them without taking the lock in `routes.rs`; expected: the cases FAIL
- [x] Take the lock; expected: the cases PASS and the lock-less one still finds its failure
- [x] Test `shutdown_does_not_wait_for_a_stuck_call`: stop an apply after each of its steps, give up at once, expect the true original and no routes
- [x] Test `failed_removal_stays_recorded`

### Task 2: Use it in the service

**Files:** Modify `helper/src/service.rs`, `docs/split-tunneling.md`

**Interfaces:** Consumes Task 1. Produces `take_over(state: &mut State, gone: &str) -> bool`, true and cleared if `gone` is still the client.

- [x] Test `take_over`: own client clears the fields; another client's stay untouched
- [x] Replace the route code of the five callers; `State` keeps `sender`, `watcher`, `rules_applied`
- [x] `stop_watching_if_idle` reads `applied()` while holding the `State` lock, so a watcher that was just started isn't stopped
- [x] `make check` and `cargo doc --no-deps --workspace`, 0 warnings
- [x] Device check from the spec (user)
