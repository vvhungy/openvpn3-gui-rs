//! The kill-switch table: who loaded it, and one change at a time.
//!
//! Its lock is not the one of [`crate::routes`]: a route change that hangs must not
//! keep the firewall from being removed, or loaded for another VPN.

use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use tracing::{info, warn};

use crate::nft;
use crate::system::System;

#[derive(Debug, Default)]
struct Record {
    /// The client whose rules may be up. They go when it leaves.
    client: Option<String>,
    /// What that client counts on. `None` if it has been told that its last load
    /// failed, or if the rules are to go.
    kept: Option<Kept>,
    /// The helper is on its way out: nothing may be loaded any more.
    shutting_down: bool,
}

#[derive(Debug)]
struct Kept {
    script: String,
    /// How the kernel showed the table right after `script` was run. `None` if it
    /// couldn't be read; then only a missing table is noticed.
    live: Option<String>,
}

/// What came of [`Firewall::refresh`].
#[derive(Debug, PartialEq, Eq)]
pub enum Refreshed {
    /// The rules are as they were loaded.
    Unchanged,
    /// Nobody has loaded any. A client that thinks it has some talks to a helper that
    /// has started since.
    NoneWanted,
    /// It can't be told. Nothing was changed.
    Unknown(String),
    /// They were gone or changed, and have been loaded again.
    Restored,
}

#[derive(Default)]
pub struct Firewall {
    /// Held from the decision to a change until the change is recorded.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Never held across an `.await`.
    record: Arc<Mutex<Record>>,
}

impl Firewall {
    fn record(&self) -> std::sync::MutexGuard<'_, Record> {
        self.record.lock().expect("firewall record poisoned")
    }

    /// Replace the rules with `script` on behalf of `client`.
    pub async fn load(&self, sys: &impl System, client: &str, script: &str) -> Result<()> {
        let _turn = self.turn.lock().await;
        if self.record().shutting_down {
            bail!("the helper is shutting down");
        }
        let loaded = self.run_and_read(sys, script).await;
        let mut record = self.record();
        if loaded.is_ok() || record.client.as_deref().is_none_or(|c| c == client) {
            // Also after an error: nft may have been stopped just as it was done.
            record.client = Some(client.to_string());
            record.kept = loaded.as_ref().ok().map(|live| Kept {
                script: script.to_string(),
                live: live.clone(),
            });
        }
        // Otherwise the rules stay with the client that had some before. It still
        // counts on them, and this one has been told that it has none.
        loaded.map(drop)
    }

    /// Load the rules of `client` again if something else has removed or changed them.
    /// Does nothing if they aren't this client's.
    pub async fn refresh(&self, sys: &impl System, client: &str) -> Result<Refreshed> {
        let _turn = self.turn.lock().await;
        let unknown = |why: &str| Ok(Refreshed::Unknown(why.to_string()));
        let (script, expected) = {
            let record = self.record();
            match (record.client.as_deref(), &record.kept) {
                _ if record.shutting_down => return unknown("the helper ends"),
                (None, _) => return Ok(Refreshed::NoneWanted),
                (Some(by), _) if by != client => return unknown("another client's"),
                (_, None) => return unknown("the last change failed"),
                (_, Some(kept)) => (kept.script.clone(), kept.live.clone()),
            }
        };
        match sys.nft_table().await {
            Err(e) => return Ok(Refreshed::Unknown(format!("{e:#}"))),
            Ok(None) => warn!(client, "kill-switch rules are gone; loading them again"),
            Ok(found) if found == expected => return Ok(Refreshed::Unchanged),
            Ok(_) if expected.is_none() => return unknown("not read when they were loaded"),
            Ok(_) => warn!(client, "kill-switch rules were changed; loading them again"),
        }
        // After an error it is still what the client counts on, so the next one tries
        // again.
        let live = self.run_and_read(sys, &script).await?;
        self.record().kept = Some(Kept { script, live });
        Ok(Refreshed::Restored)
    }

    /// Run a script that loads rules, and read back what the kernel made of it.
    async fn run_and_read(&self, sys: &impl System, script: &str) -> Result<Option<String>> {
        run_nft(sys, script, || !self.record().shutting_down).await?;
        Ok(sys.nft_table().await.unwrap_or_else(|e| {
            warn!(err = ?e, "kill-switch rules can't be read back");
            None
        }))
    }

    /// Remove the rules, whoever loaded them. Harmless if there are none. On an
    /// error they stay recorded.
    pub async fn remove(&self, sys: &impl System) -> Result<()> {
        let _turn = self.turn.lock().await;
        self.tear_down(sys).await
    }

    /// Remove the rules if they are still those of `gone`, which has left. Another
    /// client may have replaced them since.
    pub async fn remove_for(&self, sys: &impl System, gone: &str) -> Result<()> {
        let _turn = self.turn.lock().await;
        if self.record().client.as_deref() != Some(gone) {
            return Ok(());
        }
        self.tear_down(sys).await?;
        info!(
            client = gone,
            "kill-switch rules of a client that left removed"
        );
        Ok(())
    }

    /// The helper is about to end: refuse every load that hasn't had its turn yet.
    pub fn close(&self) {
        self.record().shutting_down = true;
    }

    async fn tear_down(&self, sys: &impl System) -> Result<()> {
        // First: even if this fails, they mustn't be loaded again.
        self.record().kept = None;
        run_nft(sys, nft::remove_rules_script(), || true).await?;
        self.record().client = None;
        Ok(())
    }
}

/// Run `script`, and once more if that fails and it is still `wanted`. Each script
/// replaces or removes the table as a whole, so running it twice does no harm, and
/// after a timeout, which leaves open what is up, a second run that works settles it.
async fn run_nft(sys: &impl System, script: &str, wanted: impl Fn() -> bool) -> Result<()> {
    let Err(e) = sys.run_nft(script).await else {
        return Ok(());
    };
    if !wanted() {
        return Err(e);
    }
    warn!(err = ?e, "nft failed; trying again");
    sys.run_nft(script).await
}

#[cfg(test)]
impl Firewall {
    /// The same firewall for a caller that ignores the others' lock.
    pub fn with_own_lock(&self) -> Self {
        Self {
            turn: Arc::default(),
            record: Arc::clone(&self.record),
        }
    }

    pub fn client(&self) -> Option<String> {
        self.record().client.clone()
    }
}
