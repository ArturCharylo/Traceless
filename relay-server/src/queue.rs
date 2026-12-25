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
        self.purge_expired(now);

        // Check existing mailbox before inserting a new entry to avoid leaking empty queues on error.
        let current_mailbox_len = if let Some(mailbox_queue) = self.mailboxes.get(&mailbox_id) {
            if mailbox_queue.iter().any(|e| e.envelope_id == envelope_id) {
                return Ok(false);
            }
            mailbox_queue.len()
        } else {
            0
        };

        if current_mailbox_len >= self.config.max_per_mailbox {
            return Err(QueueError::MailboxFull);
        }
        if self.total_count >= self.config.max_total {
            return Err(QueueError::GlobalLimitReached);
        }

        self.mailboxes
            .entry(mailbox_id)
            .or_default()
            .push_back(QueuedEnvelope {
                envelope_id,
                envelope,
                stored_at: now,
            });
        self.total_count += 1;
        Ok(true)
    }

    /// Returns all non-expired pending envelopes for a mailbox in FIFO order (without removing them).
    pub fn pending_for_mailbox(
        &mut self,
        mailbox_id: &MailboxId,
        now: Instant,
    ) -> Vec<(EnvelopeId, OuterEnvelope)> {
        let Some(mailbox_queue) = self.mailboxes.get_mut(mailbox_id) else {
            return Vec::new();
        };

        let ttl = self.config.ttl;
        let original_len = mailbox_queue.len();
        mailbox_queue.retain(|e| now.saturating_duration_since(e.stored_at) < ttl);
        self.total_count -= original_len - mailbox_queue.len();

        let pending = mailbox_queue
            .iter()
            .map(|e| (e.envelope_id, e.envelope.clone()))
            .collect();

        if mailbox_queue.is_empty() {
            self.mailboxes.remove(mailbox_id);
        }

        pending
    }

    /// Removes a specific envelope once the authenticated mailbox owner sends an `Ack`.
    /// Returns `true` if the envelope existed and was removed.
    pub fn ack(&mut self, mailbox_id: &MailboxId, envelope_id: &EnvelopeId) -> bool {
        let Some(mailbox_queue) = self.mailboxes.get_mut(mailbox_id) else {
            return false;
        };

        let removed = if let Some(i) = mailbox_queue
            .iter()
            .position(|e| e.envelope_id == *envelope_id)
        {
            mailbox_queue.remove(i);
            self.total_count -= 1;
            true
        } else {
            false
        };

        if mailbox_queue.is_empty() {
            self.mailboxes.remove(mailbox_id);
        }

        removed
    }

    /// Removes all expired envelopes across every mailbox and frees empty mailbox entries.
    /// Returns the number of purged envelopes.
    pub fn purge_expired(&mut self, now: Instant) -> usize {
        let ttl = self.config.ttl;
        let mut purged_count = 0;

        self.mailboxes.retain(|_, mailbox_queue| {
            let original_len = mailbox_queue.len();
            mailbox_queue.retain(|e| now.saturating_duration_since(e.stored_at) < ttl);
            purged_count += original_len - mailbox_queue.len();
            !mailbox_queue.is_empty()
        });

        self.total_count -= purged_count;
        purged_count
    }

    pub fn total_len(&self) -> usize {
        self.total_count
    }
}