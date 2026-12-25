use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use shared_protocol::packet::OuterEnvelope;
use shared_protocol::wire::{EnvelopeId, MailboxId};

#[derive(Debug, Clone, Copy)]
pub struct QueueConfig {
    pub max_per_mailbox: usize,
    pub max_total: usize,
    pub ttl: Duration,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_per_mailbox: 100,
            max_total: 10_000,
            ttl: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    MailboxFull,
    GlobalLimitReached,
}

#[derive(Debug, Clone)]
pub struct QueuedEnvelope {
    pub envelope_id: EnvelopeId,
    pub envelope: OuterEnvelope,
    pub stored_at: Instant,
}

pub struct OfflineQueue {
    config: QueueConfig,
    mailboxes: HashMap<MailboxId, VecDeque<QueuedEnvelope>>,
    total_count: usize,
}

impl OfflineQueue {
    pub fn new(config: QueueConfig) -> Self {
        Self {
            config,
            mailboxes: HashMap::new(),
            total_count: 0,
        }
    }

    /// Stores an envelope for a mailbox if it is not already queued.
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if a duplicate `envelope_id` was already present.
    pub fn enqueue(
        &mut self,
        mailbox_id: MailboxId,
        envelope_id: EnvelopeId,
        envelope: OuterEnvelope,
        now: Instant,
    ) -> Result<bool, QueueError> {
        // TODO:
        // 1. Prune expired entries for this mailbox first (so expired items don't block new ones).
        // 2. Check if `envelope_id` is already queued for this mailbox -> return `Ok(false)`.
        // 3. Enforce `max_per_mailbox` (return `Err(QueueError::MailboxFull)`).
        // 4. Enforce `max_total` (return `Err(QueueError::GlobalLimitReached)`).
        // 5. Push `QueuedEnvelope { envelope_id, envelope, stored_at: now }`, increment `total_count`, return `Ok(true)`.
        todo!()
    }

    /// Returns all non-expired pending envelopes for a mailbox in FIFO order (without removing them).
    pub fn pending_for_mailbox(
        &mut self,
        mailbox_id: &MailboxId,
        now: Instant,
    ) -> Vec<(EnvelopeId, OuterEnvelope)> {
        // TODO:
        // 1. Prune expired entries for `mailbox_id`.
        // 2. Clone `(item.envelope_id, item.envelope)` for remaining items and return them.
        todo!()
    }

    /// Removes a specific envelope once the authenticated mailbox owner sends an `Ack`.
    /// Returns `true` if the envelope existed and was removed.
    pub fn ack(&mut self, mailbox_id: &MailboxId, envelope_id: &EnvelopeId) -> bool {
        // TODO:
        // 1. Find the queue for `mailbox_id`.
        // 2. Find position of `envelope_id`, remove it, decrement `total_count`.
        // 3. If the mailbox queue becomes empty, remove the key from `self.mailboxes` to prevent memory leaks.
        todo!()
    }

    /// Removes all expired envelopes across every mailbox and frees empty mailbox entries.
    /// Returns the number of purged envelopes.
    pub fn purge_expired(&mut self, now: Instant) -> usize {
        // TODO:
        // Iterate over `self.mailboxes`, remove entries where `now.saturating_duration_since(e.stored_at) >= self.config.ttl`,
        // update `self.total_count`, drop empty `VecDeque`s via `retain`, and return total removed count.
        todo!()
    }

    pub fn total_len(&self) -> usize {
        self.total_count
    }
}