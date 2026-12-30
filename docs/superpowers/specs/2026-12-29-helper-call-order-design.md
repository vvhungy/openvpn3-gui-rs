# Helper: route calls one at a time, tested in every order

Status: approved (2026-12-29)

## Why

zbus runs every call to the helper in its own task, and nothing orders the calls
that change split-tunnel routes. When two overlap:

- **The original `rp_filter` is lost.** Call A reads 1 and writes 2. Call B reads
  2 and records it first as the original. Teardown then "restores" 2.
- **The helper's record can disagree with the kernel**, e.g. routes removed but
  still recorded as active.

Two VPNs connecting at nearly the same time are enough, as the app starts one
apply per connected session. Found by reading the code and with a throwaway
model; not reproduced on a device. Ordinary tests miss it because each call is
correct on its own.

## Goals

1. Calls that change routes run one at a time.
2. `cargo test` runs the real call sequences in every order and fails if one
   breaks a rule below.

**Not goals:** the kill-switch decisions in the app (next step, if this proves
useful), a general framework, any change to the D-Bus interface or to what the
user sees.

**It would be a failure if** a stuck route call could delay lifting the firewall.

## Approaches

| | For | Against |
|---|---|---|
| **Own explorer, real code (chosen)** | No new crate; nothing to drift from | The helper's system access moves behind a trait |
| Own explorer, separate model | No production change | A second copy of the logic, which can drift |
| Stateright | Ready-made, state viewer | New dev dependency, and also a separate model |
| `proptest-state-machine` | Runs real code | Random: can miss the rare order |

The user picked our own explorer. Running it on the real code instead of a model
is a proposal made while writing this.

## Design

**The lock.** One `tokio::sync::Mutex` for route changes, held from the first
step to the last by:

- `ApplyBypassRoutes`, which reads the network list and swaps the client watcher
  while holding it
- `RemoveBypassRoutes`
- the route part of the cleanup when the app disappears
- the route part of the cleanup at shutdown: waits at most 5 seconds, then goes
  ahead anyway. From its start on, an apply that hasn't had its turn is refused

**The firewall stays outside it.** Every cleanup removes the firewall rules first,
without waiting, so stuck route calls can't keep the user offline. The app already
orders its own firewall calls (`RULES_LOCK`).

**Cleanup isn't cut short** (replaced by T4, below). A new client's call aborts the old client's watcher,
even halfway through its cleanup, when the originals are already forgotten but not
yet restored. Once it holds the lock, the cleanup checks that no other client has
taken over, and gives up its watcher entry so that nobody can abort it any more.

**The code.** The route sequences move from `service.rs` to a new module and reach
the system through a small trait: read and write `rp_filter`, find the gateway,
add and remove rules and routes. The real version calls today's functions in
`bypass.rs`. Choosing the value to record and restore stays in the real code.

**The explorer** (test code only). The fake system keeps `rp_filter`, rules and
routes in memory and pauses at every step. The explorer polls the calls by hand,
picks which one goes next, and starts over until every order has been run.

## Rules checked

After every order:

1. Once everything is removed, each interface has its true original `rp_filter`
   and no routes are left.
2. If routes are up, the helper has them recorded. If none are recorded, as after a
   failed apply, every `rp_filter` is back already.
3. The end state is one that running the calls one after another could also give.

Cases: Apply + Apply, Apply + Remove, Apply + app disappears, Apply + shutdown,
all three of Apply + Apply + Remove, a change of interface between two Applies,
and each step of an Apply failing once.

**Checks on the test itself**

- The same cases with a separate lock per call must break rule 1. If they pass,
  the test is blind. This also shows the bug before the fix.
- Hitting the limit on the number of orders is a failure, never a pass.
- A failure prints the order of steps that led to it.

## Limits

- The fake is only as right as our picture of the kernel, so a device check stays
  necessary.
- A route command that hangs also holds up later route calls, and with them the
  app's kill-switch. Each command is therefore killed after 5 seconds.

## Done when

- The test fails without the lock, passes with it, and `make check` is green.
- On a device: set the interface's `rp_filter` to 1, connect two VPNs together
  with split tunneling on, disconnect both, and read back 1. On the development
  laptop `conf.all` is 2, so the bug has no effect there, but the interface's own
  value can still be read back.

## Left to the builder

Names, how the trait is split, and the limit on the number of orders. `tokio`
needs its `sync` and `time` features in the helper; no new crate.

## T4: the firewall of a restarted app (2026-12-29)

**The gap.** When the app restarts quickly, the helper's cleanup after the old one
can remove the firewall the new one has just loaded. The new app goes on showing the
kill-switch as on. By reading only; the lock-less test reproduces it on the stand-in.

**The cause.** One "current client" and one watcher stood for the firewall and the
routes together, and the firewall was removed without asking whose it was.

**The change**

- The firewall gets a lock of its own, so a hung route call still can't delay it.
- The firewall and the routes each record the client they were installed for. The
  record is also made after an error, as the change may have taken effect. But a
  failed load never takes the firewall from the client that had it before: that one
  still counts on it, and the new one has been told that it has none.
- Each client gets one cleanup, which nobody aborts. It removes only what is still
  that client's; the check and the removal happen under the same lock.
- The cleanup is set up after each change, never before. A client can leave during
  its call, and a cleanup that ran first would find nothing.
- Loading rules is refused once shutdown has begun. nft is stopped after 5 seconds.

**Rules added to the tests:** a firewall that is up is recorded; firewall and routes
each end as in some order of whole calls; a cleanup never removes what another client
installed; nothing stays up once its client is gone; once every client has left, or the helper
has shut down, nothing is left.

## T5: when the cleanup itself fails (2026-12-29)

A step that failed was logged and forgotten; at worst the user stayed offline.

- Waiting for a client to leave, and the cleanup after it, are tried again until they
  work: after 5 seconds, then less often, at least once a minute.
- nft is run a second time after a failure. Its scripts replace or remove the table as
  a whole, so that does no harm, and if it works it is clear what is up.
- An original `rp_filter` that can't be written back stays on record, unless the
  interface is gone.
- Deleted rules and routes are read back. `ip` fails the same way for "nothing there"
  and "couldn't delete it".
- A step that fails doesn't keep the others from being tried, unless `ip` hangs.

If the helper loses the system bus for good, the firewall stays up. The user decided so
on 2026-12-29: protection ends only when the user ends it.
