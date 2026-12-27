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
        let ttl = self.config.ttl;
        let (expired_count, mailbox_is_empty) =
            if let Some(mailbox_queue) = self.mailboxes.get_mut(&mailbox_id) {
                let original_len = mailbox_queue.len();
                mailbox_queue.retain(|e| now.saturating_duration_since(e.stored_at) < ttl);
                (original_len - mailbox_queue.len(), mailbox_queue.is_empty())
            } else {
                (0, false)
            };
        self.total_count -= expired_count;
        if mailbox_is_empty {
            self.mailboxes.remove(&mailbox_id);
        }

        if self.total_count >= self.config.max_total {
            self.purge_expired(now);
        }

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

#[cfg(test)]
mod tests {
    use super::*;
    use shared_protocol::packet::PROTOCOL_VERSION;

    fn mailbox(id: u8) -> MailboxId {
        MailboxId::from([id; 32])
    }

    fn envelope_id(id: u8) -> EnvelopeId {
        EnvelopeId::from([id; 32])
    }

    fn dummy_envelope() -> OuterEnvelope {
        OuterEnvelope {
            version: PROTOCOL_VERSION,
            recipient_mailbox_id: [0u8; 32],
            sender_ephemeral_public_key: [0u8; 32],
            nonce: [0u8; 12],
            ciphertext: Vec::new(),
        }
    }

    fn test_config(max_per_mailbox: usize, max_total: usize, ttl_secs: u64) -> QueueConfig {
        QueueConfig {
            max_per_mailbox,
            max_total,
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    #[test]
    fn enqueue_preserves_fifo_order_and_pending_is_non_destructive() {
        let mut queue = OfflineQueue::new(test_config(10, 100, 60));
        let now = Instant::now();
        let m1 = mailbox(1);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.enqueue(m1, envelope_id(2), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.enqueue(m1, envelope_id(3), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.total_len(), 3);

        // First read preserves FIFO order.
        let first_read: Vec<EnvelopeId> = queue
            .pending_for_mailbox(&m1, now)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(first_read, vec![envelope_id(1), envelope_id(2), envelope_id(3)]);

        // Second read confirms items were not removed.
        let second_read: Vec<EnvelopeId> = queue
            .pending_for_mailbox(&m1, now)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(second_read, first_read);
        assert_eq!(queue.total_len(), 3);
    }

    #[test]
    fn enqueue_deduplicates_even_when_limits_are_reached() {
        let mut queue = OfflineQueue::new(test_config(2, 2, 60));
        let now = Instant::now();
        let m1 = mailbox(1);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(true));
        // Duplicate while below limit.
        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(false));
        assert_eq!(queue.total_len(), 1);

        // Fill the mailbox and global limit.
        assert_eq!(queue.enqueue(m1, envelope_id(2), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.total_len(), 2);

        // Duplicate check happens before capacity checks, so it must still return Ok(false).
        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(false));
        assert_eq!(queue.total_len(), 2);

        // A genuinely new envelope hits the mailbox limit.
        assert_eq!(
            queue.enqueue(m1, envelope_id(3), dummy_envelope(), now),
            Err(QueueError::MailboxFull)
        );
    }

    #[test]
    fn max_per_mailbox_enforced_and_zero_limit_does_not_leak_entry() {
        let now = Instant::now();

        // Standard per-mailbox limit still allows other mailboxes to enqueue.
        let mut queue = OfflineQueue::new(test_config(2, 10, 60));
        let m1 = mailbox(1);
        let m2 = mailbox(2);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.enqueue(m1, envelope_id(2), dummy_envelope(), now), Ok(true));
        assert_eq!(
            queue.enqueue(m1, envelope_id(3), dummy_envelope(), now),
            Err(QueueError::MailboxFull)
        );
        assert_eq!(queue.enqueue(m2, envelope_id(4), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.total_len(), 3);

        // Zero per-mailbox limit must not insert an empty VecDeque into the map.
        let mut zero_queue = OfflineQueue::new(test_config(0, 10, 60));
        assert_eq!(
            zero_queue.enqueue(m1, envelope_id(1), dummy_envelope(), now),
            Err(QueueError::MailboxFull)
        );
        assert!(zero_queue.mailboxes.is_empty());
        assert_eq!(zero_queue.total_len(), 0);
    }

    #[test]
    fn max_total_enforced_without_leaking_empty_mailbox() {
        let mut queue = OfflineQueue::new(test_config(5, 2, 60));
        let now = Instant::now();
        let m1 = mailbox(1);
        let m2 = mailbox(2);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.enqueue(m1, envelope_id(2), dummy_envelope(), now), Ok(true));

        // Enqueueing into a new mailbox fails with GlobalLimitReached and must not leak a map key.
        assert_eq!(
            queue.enqueue(m2, envelope_id(3), dummy_envelope(), now),
            Err(QueueError::GlobalLimitReached)
        );
        assert!(!queue.mailboxes.contains_key(&m2));
        assert_eq!(queue.mailboxes.len(), 1);
        assert_eq!(queue.total_len(), 2);
    }

    #[test]
    fn ack_removes_item_updates_count_and_drops_empty_mailbox() {
        let mut queue = OfflineQueue::new(test_config(10, 100, 60));
        let now = Instant::now();
        let m1 = mailbox(1);
        let unknown = mailbox(99);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), now), Ok(true));
        assert_eq!(queue.enqueue(m1, envelope_id(2), dummy_envelope(), now), Ok(true));

        // Unknown mailbox or unknown envelope returns false.
        assert!(!queue.ack(&unknown, &envelope_id(1)));
        assert!(!queue.ack(&m1, &envelope_id(99)));
        assert_eq!(queue.total_len(), 2);

        // Ack first item: mailbox still exists with the second item.
        assert!(queue.ack(&m1, &envelope_id(1)));
        assert_eq!(queue.total_len(), 1);
        assert!(queue.mailboxes.contains_key(&m1));

        // Ack last item: mailbox entry must be removed from HashMap.
        assert!(queue.ack(&m1, &envelope_id(2)));
        assert_eq!(queue.total_len(), 0);
        assert!(!queue.mailboxes.contains_key(&m1));
        assert!(queue.mailboxes.is_empty());

        // Repeated ack returns false.
        assert!(!queue.ack(&m1, &envelope_id(2)));
    }

    #[test]
    fn purge_expired_respects_ttl_boundary_updates_total_and_drops_empty_mailboxes() {
        let mut queue = OfflineQueue::new(test_config(10, 100, 60));
        let t0 = Instant::now();
        let m1 = mailbox(1);
        let m2 = mailbox(2);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), t0), Ok(true));
        assert_eq!(
            queue.enqueue(m2, envelope_id(2), dummy_envelope(), t0 + Duration::from_secs(30)),
            Ok(true)
        );
        assert_eq!(queue.total_len(), 2);

        // Just before TTL (59s < 60s): nothing expires.
        assert_eq!(queue.purge_expired(t0 + Duration::from_secs(59)), 0);
        assert_eq!(queue.total_len(), 2);
        assert_eq!(queue.mailboxes.len(), 2);

        // Exact TTL boundary (60s >= 60s): m1 expires and its HashMap entry is removed.
        assert_eq!(queue.purge_expired(t0 + Duration::from_secs(60)), 1);
        assert_eq!(queue.total_len(), 1);
        assert!(!queue.mailboxes.contains_key(&m1));
        assert!(queue.mailboxes.contains_key(&m2));

        // Remaining item in m2 expires at t0 + 90s.
        assert_eq!(queue.purge_expired(t0 + Duration::from_secs(90)), 1);
        assert_eq!(queue.total_len(), 0);
        assert!(queue.mailboxes.is_empty());
    }

    #[test]
    fn pending_for_mailbox_prunes_only_target_mailbox_and_cleans_up_when_empty() {
        let mut queue = OfflineQueue::new(test_config(10, 100, 60));
        let t0 = Instant::now();
        let m1 = mailbox(1);
        let m2 = mailbox(2);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), t0), Ok(true));
        assert_eq!(
            queue.enqueue(m1, envelope_id(2), dummy_envelope(), t0 + Duration::from_secs(20)),
            Ok(true)
        );
        assert_eq!(queue.enqueue(m2, envelope_id(3), dummy_envelope(), t0), Ok(true));
        assert_eq!(queue.total_len(), 3);

        // At t0 + 60s, envelope 1 in m1 expires; envelope 2 remains.
        let pending_ids: Vec<EnvelopeId> = queue
            .pending_for_mailbox(&m1, t0 + Duration::from_secs(60))
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(pending_ids, vec![envelope_id(2)]);
        // Only m1 was pruned, so total_len drops by 1 (m2's expired item is still untouched).
        assert_eq!(queue.total_len(), 2);
        assert!(queue.mailboxes.contains_key(&m1));

        // At t0 + 80s, envelope 2 also expires and m1 is removed from the HashMap.
        assert!(queue.pending_for_mailbox(&m1, t0 + Duration::from_secs(80)).is_empty());
        assert_eq!(queue.total_len(), 1);
        assert!(!queue.mailboxes.contains_key(&m1));
    }

    #[test]
    fn enqueue_purges_expired_entries_before_enforcing_limits() {
        let mut queue = OfflineQueue::new(test_config(1, 1, 60));
        let t0 = Instant::now();
        let m1 = mailbox(1);
        let m2 = mailbox(2);

        assert_eq!(queue.enqueue(m1, envelope_id(1), dummy_envelope(), t0), Ok(true));

        // Still within TTL: global limit blocks m2.
        assert_eq!(
            queue.enqueue(m2, envelope_id(2), dummy_envelope(), t0 + Duration::from_secs(30)),
            Err(QueueError::GlobalLimitReached)
        );

        // Once m1's item expires, enqueueing into m2 succeeds and total_count stays accurate.
        assert_eq!(
            queue.enqueue(m2, envelope_id(2), dummy_envelope(), t0 + Duration::from_secs(60)),
            Ok(true)
        );
        assert_eq!(queue.total_len(), 1);
        assert!(!queue.mailboxes.contains_key(&m1));
        assert!(queue.mailboxes.contains_key(&m2));
    }
}