//! Notifications: asynchronous signals.
//!
//! A notification is one word of bits. `notify_signal` ORs the badge of the
//! signaller's capability into it (bit 0 for an unbadged capability) and never
//! blocks; `notify_wait` blocks until the word is non-zero, then returns it and
//! clears it. Distinct badges therefore tell a waiter *who* signalled, and any
//! number of signals before a wait coalesce into one word: nothing is queued, so
//! signalling can never exhaust kernel memory.
//!
//! The kernel itself signals notifications for events in the outside world: the
//! one bound with `console_notify` whenever a typed line is ready. A thread
//! waiting on such a notification can be woken by a device, which is what lets
//! the kernel idle instead of declaring a deadlock.
//!
//! Invariant (checked by the self-audit): a notification never has pending bits
//! and waiting threads at the same time.

use kcore::abi;

use super::Kernel;
use super::object::*;

/// The bits a capability with `badge` signals.
pub(super) const fn signal_bits(badge: u64) -> u64 {
    if badge == 0 { 1 } else { badge }
}

impl Kernel {
    /// Signals `n` with `bits`: hands them to the first waiting thread, or keeps
    /// them in the word until somebody waits.
    pub(super) fn notify_signal(&mut self, n: NotificationId, bits: u64) {
        loop {
            let Some(ntfn) = self.notifications.get_mut(n) else {
                return; // destroyed: a weak binding outlived it
            };
            match ntfn.waiters.pop_front() {
                Some(t)
                    if self
                        .threads
                        .get(t)
                        .is_some_and(|th| th.state == ThreadState::BlockedNotify(n)) =>
                {
                    // Waiters only exist while the word is empty.
                    if let Some(th) = self.threads.get_mut(t) {
                        th.ctx.rdi = bits;
                    }
                    self.complete(t, Ok(()));
                    return;
                }
                Some(_) => {} // stale entry
                None => {
                    ntfn.word |= bits;
                    return;
                }
            }
        }
    }

    /// Takes the pending bits of `n` (0 if there are none).
    pub(super) fn notify_take(&mut self, n: NotificationId) -> u64 {
        self.notifications
            .get_mut(n)
            .map_or(0, |ntfn| core::mem::take(&mut ntfn.word))
    }

    /// `t` waits on `n`: returns the pending bits at once, or blocks.
    pub(super) fn notify_wait(&mut self, t: ThreadId, n: NotificationId) {
        let bits = self.notify_take(n);
        if bits != 0 {
            if let Some(th) = self.threads.get_mut(t) {
                th.ctx.rdi = bits;
            }
            self.complete(t, Ok(()));
            return;
        }
        let Some(ntfn) = self.notifications.get_mut(n) else {
            self.complete(t, Err(abi::Error::Dead));
            return;
        };
        ntfn.waiters.push_back(t);
        if let Some(th) = self.threads.get_mut(t) {
            th.state = ThreadState::BlockedNotify(n);
        }
    }

    /// The last capability to `id` is gone: every waiting thread is released
    /// with `EDEAD` and the budget is refunded.
    pub(super) fn destroy_notification(&mut self, id: NotificationId) {
        let Some(ntfn) = self.notifications.remove(id) else {
            return;
        };
        self.refund(ntfn.charge);
        for t in ntfn.waiters {
            if self
                .threads
                .get(t)
                .is_some_and(|th| th.state == ThreadState::BlockedNotify(id))
            {
                self.complete(t, Err(abi::Error::Dead));
            }
        }
    }
}
