//! Hash-chained, append-only event log (fixed-size ring of the most recent entries).
//!
//! `chain_n = SHA-256(chain_{n-1} || seq || time || kind || data)`. The head digest commits to the
//! whole history, so it can be included in attestations. The log also keeps `base`, the chain value
//! immediately preceding the oldest entry still in the ring, so every held entry — including the oldest
//! — is re-derivable: editing, dropping or reordering any held entry breaks verification.

use crate::crypto::sha256;

/// Ring capacity.
pub const LOG_CAPACITY: usize = 32;
const CAP: u64 = LOG_CAPACITY as u64;

/// Event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    /// Device provisioned (data = device id).
    Provisioned = 1,
    /// Heartbeat accepted (data = heartbeat body digest).
    Heartbeat = 2,
    /// License installed (data = license body digest).
    License = 3,
    /// Firmware version committed (data = image digest).
    Firmware = 4,
    /// Batch authorized (data = prompt digest).
    Batch = 5,
    /// Snapshot reported (data = shard digest).
    Snapshot = 6,
    /// Lifecycle suspended (data = reason code in byte 0).
    Suspended = 7,
    /// Bricked and zeroized (data = cause bits in bytes 0..2).
    Bricked = 8,
    /// An operation was rejected (data = error code in byte 0).
    Rejected = 9,
    /// Annex C lease installed (data = lease body digest).
    Lease = 10,
    /// Suspension order applied (data = order body digest).
    Suspension = 11,
    /// Hardware receipt countersigned (data = receipt body digest).
    Receipt = 12,
}

/// One log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Sequence number (strictly increasing, starts at 1).
    pub seq: u64,
    /// Secure-clock time.
    pub time: u64,
    /// Event kind.
    pub kind: u8,
    /// Event payload digest / code.
    pub data: [u8; 32],
    /// Chain value after this entry.
    pub chain: [u8; 32],
}

const EMPTY: Entry = Entry {
    seq: 0,
    time: 0,
    kind: 0,
    data: [0; 32],
    chain: [0; 32],
};

fn link(prev: &[u8; 32], seq: u64, time: u64, kind: u8, data: &[u8; 32]) -> [u8; 32] {
    sha256(&[prev, &seq.to_be_bytes(), &time.to_be_bytes(), &[kind], data])
}

fn slot(seq: u64) -> usize {
    usize::try_from(seq % CAP).unwrap_or(0)
}

/// The event log.
pub struct EventLog {
    head: [u8; 32],
    base: [u8; 32],
    count: u64,
    ring: [Entry; LOG_CAPACITY],
}

impl Default for EventLog {
    fn default() -> Self {
        let genesis = sha256(&[b"flexheg/log-genesis"]);
        Self {
            head: genesis,
            base: genesis,
            count: 0,
            ring: [EMPTY; LOG_CAPACITY],
        }
    }
}

impl EventLog {
    /// Append an event and return the new head.
    pub fn append(&mut self, time: u64, kind: EventKind, data: [u8; 32]) -> [u8; 32] {
        let seq = self.count + 1;
        if self.count >= CAP {
            // The slot about to be reused holds the oldest entry; it becomes the new base.
            self.base = self.ring[slot(seq)].chain;
        }
        let chain = link(&self.head, seq, time, kind as u8, &data);
        self.ring[slot(seq)] = Entry {
            seq,
            time,
            kind: kind as u8,
            data,
            chain,
        };
        self.head = chain;
        self.count = seq;
        chain
    }

    /// Current head digest.
    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// Number of events ever appended.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Most recent entry, if any.
    pub fn last(&self) -> Option<Entry> {
        (self.count > 0).then(|| self.ring[slot(self.count)])
    }

    /// Re-derive every held entry from `base` and check it ends at `head`.
    pub fn verify_ring(&self) -> bool {
        let first = self.count.saturating_sub(CAP) + 1;
        let mut prev = self.base;
        for seq in first..=self.count {
            let entry = self.ring[slot(seq)];
            if entry.seq != seq
                || link(&prev, entry.seq, entry.time, entry.kind, &entry.data) != entry.chain
            {
                return false;
            }
            prev = entry.chain;
        }
        prev == self.head
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_links_across_wraparound() {
        let mut log = EventLog::default();
        assert!(log.verify_ring());
        for i in 0..80u64 {
            log.append(i, EventKind::Batch, [u8::try_from(i % 256).unwrap(); 32]);
            assert!(log.verify_ring(), "after {i}");
        }
        assert_eq!(log.count(), 80);
        assert_eq!(log.last().unwrap().seq, 80);
    }

    #[test]
    fn any_edit_is_detected_including_the_oldest_entry() {
        for target in 1..=3u64 {
            let mut log = EventLog::default();
            log.append(1, EventKind::Heartbeat, [1; 32]);
            log.append(2, EventKind::License, [2; 32]);
            log.append(3, EventKind::Batch, [3; 32]);
            log.ring[slot(target)].data[0] ^= 1;
            assert!(!log.verify_ring(), "edit of entry {target} not detected");
        }
        let mut wrapped = EventLog::default();
        for i in 0..40u64 {
            wrapped.append(i, EventKind::Snapshot, [9; 32]);
        }
        let oldest = wrapped.count() - CAP + 1;
        wrapped.ring[slot(oldest)].time ^= 1;
        assert!(!wrapped.verify_ring());
    }
}
