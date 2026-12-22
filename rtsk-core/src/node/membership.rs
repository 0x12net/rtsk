//! Membership: installing a manifest that came from the host or the
//! network, and what follows from it for the rest of the node. The
//! manifest itself, its members and its rules live in [`crate::db::Db`];
//! this module keeps no state of its own.
use super::{Command, Node};
use crate::{id::*, record::*};
use serde_json::json;
use std::collections::BTreeSet;
impl Node {
    /// An installed manifest removed this node: the host saves it and stops.
    pub fn excluded(&self) -> bool {
        !self.db.members.contains_key(&self.db.own)
    }
    /// A manifest the host gives: once installed it goes to every member.
    /// A manifest from the network is never forwarded; sync hands it on.
    pub fn load(&mut self, now: super::Now, bytes: &[u8]) -> Check<()> {
        self.at(now);
        Record::parse(bytes)
            .and_then(|r| self.install(r, true))
            .inspect_err(|e| self.drop_event(*e))
    }
    /// Install manifest `r`; one the host loaded (`load`) is pushed to
    /// every member of it, one received is never forwarded.
    pub(super) fn install(&mut self, r: Record, loaded: bool) -> Check<()> {
        let before: BTreeSet<Id> = self.db.members.keys().copied().collect();
        self.db.install(r.clone())?;
        self.out.push(Command::SaveManifest(r.raw.clone()));
        self.log(
            "manifest",
            json!({"level":"info","network":self.db.manifest.network,"serial":r.seq}),
        );
        // Removed: the host saves the manifest and stops (`excluded`); the
        // operator returns the node with `rtsk join`.
        if self.excluded() {
            self.log("member", json!({"level":"error","reason":Reason::Excluded}));
            return Ok(());
        }
        // A removed member gets nothing more: its keys, session, peer state
        // and routes go at once, and its datagrams drop as `member`.
        self.rekey();
        for &a in &before {
            if !self.db.members.contains_key(&a) {
                self.net.remove(a);
            }
        }
        (self.net.learned).retain(|id, _| self.db.members.contains_key(id));
        self.push.retain(&self.db.members);
        self.push_added(&before);
        self.routes();
        self.sync_manifest();
        if loaded {
            self.push_manifest(&r)
        }
        self.announce();
        Ok(())
    }
}
