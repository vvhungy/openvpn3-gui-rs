//! Everything the helper has installed, and its removal once the client it was
//! installed for leaves the bus. Without that, a crash of the app would leave the
//! user without network.
//!
//! The firewall and the routes each know their own client. After a restart of the
//! app the two can differ for a while, and what the new one has already replaced
//! must survive the cleanup after the old one.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tracing::{error, info, warn};

use crate::firewall::Firewall;
use crate::routes::Routes;
use crate::system::System;

#[derive(Default)]
pub struct Installed {
    pub firewall: Firewall,
    pub routes: Routes,
    /// Clients with a cleanup waiting for them to leave.
    watched: Arc<Mutex<HashSet<String>>>,
}

impl Installed {
    fn watched(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.watched.lock().expect("watched clients poisoned")
    }

    /// The task that waits until `client` is `gone` and then removes what is still
    /// installed for it. `None` if there is one already. Whatever fails is tried
    /// again until it works: nobody else would do it. (If the helper has lost the bus
    /// for good, waiting for the client never works again.)
    ///
    /// Call it after every change made for `client`, successful or not, and never
    /// before: a client can leave while its call is still under way, and a cleanup
    /// that ran ahead of the change would find nothing to remove.
    #[must_use = "nothing is cleaned up unless the task runs"]
    pub fn clean_up_after<S: System, G: Future<Output = Result<()>>, F: Fn() -> G>(
        self: &Arc<Self>,
        client: &str,
        sys: S,
        gone: F,
    ) -> Option<impl Future<Output = ()> + use<S, G, F>> {
        if !self.watched().insert(client.to_string()) {
            return None;
        }
        let this = Arc::clone(self);
        let client = client.to_string();
        Some(async move {
            let mut failures = 0;
            while let Err(e) = gone().await {
                error!(client, err = ?e, "can't tell whether the client is there; asking again");
                sys.wait_after(failures).await;
                failures += 1;
            }
            // Before the removal: a change that comes too late for it then gets a
            // task of its own.
            this.watched().remove(&client);
            info!(client, "client left the bus");
            let mut failures = 0;
            loop {
                // The firewall first: it is what cuts the user off.
                let firewall = this.firewall.remove_for(&sys, &client).await;
                let routes = this.routes.remove_for(&sys, &client).await;
                if firewall.is_ok() && routes.is_ok() {
                    return;
                }
                error!(client, ?firewall, ?routes, "cleanup failed; trying again");
                sys.wait_after(failures).await;
                failures += 1;
            }
        })
    }

    /// Remove everything because the helper ends. Best effort. `give_up` limits the
    /// wait for a route change that is still running.
    pub async fn shut_down(&self, sys: &impl System, give_up: impl Future<Output = ()>) {
        self.firewall.close();
        self.routes.close();
        if let Err(e) = self.firewall.remove(sys).await {
            error!(err = ?e, "firewall rules stay up after the helper has ended");
        }
        if let Err(e) = self.routes.remove_or_give_up(sys, give_up).await {
            warn!(err = ?e, "shutdown cleanup bypass routing failed");
        }
    }
}

#[cfg(test)]
impl Installed {
    /// The same state for a caller that ignores the others' locks.
    pub fn with_own_locks(&self) -> Self {
        Self {
            firewall: self.firewall.with_own_lock(),
            routes: self.routes.with_own_lock(),
            watched: Arc::clone(&self.watched),
        }
    }
}
