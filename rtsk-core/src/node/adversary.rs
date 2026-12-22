//! Simulator only (feature `adversary`): taps that turn an honest core
//! into the simulator's malicious member. The core keeps running its own
//! protocol; the simulator sees every SYNC frame it receives, rewrites or
//! replaces every message it sends to a member, and injects messages of
//! its own in the core's sessions. So a malicious member needs no second
//! protocol implementation: it is this core with its member key, lying
//! only where the simulator chooses to.
use super::Node;
use crate::{id::Id, wire::Msg};
use std::net::SocketAddr;
#[derive(Default)]
pub(super) struct Taps {
    /// Messages to members, held instead of sent.
    pub(super) held: Vec<(SocketAddr, Id, Msg)>,
    /// SYNC frames of members in their current sessions.
    pub(super) heard: Vec<(Id, Msg)>,
}
impl Node {
    /// From now on every message to a member waits in [`Node::held`] and
    /// every SYNC frame of a member is copied to [`Node::heard`].
    pub fn tap(&mut self) {
        self.taps = Some(Taps::default())
    }
    /// The messages held since the last call, with route and member.
    pub fn held(&mut self) -> Vec<(SocketAddr, Id, Msg)> {
        self.taps
            .as_mut()
            .map(|t| std::mem::take(&mut t.held))
            .unwrap_or_default()
    }
    /// The SYNC frames received since the last call, with their senders.
    pub fn heard(&mut self) -> Vec<(Id, Msg)> {
        self.taps
            .as_mut()
            .map(|t| std::mem::take(&mut t.heard))
            .unwrap_or_default()
    }
    /// Send a held message, as it is or rewritten, in the current session.
    pub fn emit(&mut self, to: SocketAddr, peer: Id, m: Msg) {
        self.transmit(to, peer, m)
    }
    /// Send `m` to `peer` in the current session along its route; a
    /// numbered message takes the next message ID, so the member's window
    /// takes it, and is never retried. Without a confirmed session nothing
    /// goes.
    pub fn inject(&mut self, peer: Id, mut m: Msg) {
        let Some(to) = self.addr(peer).filter(|_| self.ready(peer)) else {
            return;
        };
        if let Msg::Rec(n, ..) | Msg::Frag(n, ..) | Msg::Sync(n, ..) = &mut m {
            *n = self.net.peers.entry(peer).or_default().number()
        }
        self.transmit(to, peer, m)
    }
}
