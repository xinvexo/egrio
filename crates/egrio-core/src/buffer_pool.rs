//! Fixed-size byte buffers lent to data paths only while they hold bytes.
//!
//! A relay direction or a UDP datagram borrows a buffer when bytes arrive
//! and returns it once they have been passed on, so an idle connection holds
//! none. Each pool keeps up to `retain` returned buffers for the next
//! borrower; beyond that they go back to the allocator, which bounds what an
//! idle process keeps.
//!
//! `retain` has to cover the borrowers asking at once, or a borrow allocates
//! and zeroes the whole buffer again -- and it is also the only bound on
//! what the pools hold while nothing is moving, so it cannot simply be
//! large. Use the `buffer_pools` counters in `e2e_udp_throughput` and
//! `e2e_throughput` to compare retention against concurrent borrowers.
//!
//! The UDP read pool's borrowers are the capture queues' pumps (one buffer
//! each while inside a drain) and the session actors' reads. A capture with
//! many queues can have every pump inside a drain at the same moment.
//!
//! The relay pool's borrowers are the directions holding bytes, and a
//! direction holds its buffer only while it has some, rather than for the
//! length of the connection. Concurrent demand follows the threads running,
//! not the sessions open.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// Bytes all the pools together hold for their next borrowers. The memory
/// instruments take it out of a heap figure that is to say what the open
/// connections keep: the pools' bound is the process's, and how much of it a
/// run reaches follows how many borrowers its scheduling put side by side.
/// Counted for the instruments only, never in a shipped build.
#[cfg(feature = "bench-internals")]
static RETAINED_BYTES: AtomicUsize = AtomicUsize::new(0);
/// The same as buffers, by the power-of-two class of their size (class `n`
/// holds sizes in `(2^(n-1), 2^n]`): an instrument that names the allocations
/// a connection keeps by their size takes these out of each class.
#[cfg(feature = "bench-internals")]
static RETAINED_BUFFERS: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];

/// What every pool holds for its next borrower, in bytes.
#[cfg(feature = "bench-internals")]
pub fn pooled_buffer_bytes() -> usize {
    RETAINED_BYTES.load(Ordering::Relaxed)
}

/// The buffers every pool holds for its next borrower whose size is in
/// `(2^(class-1), 2^class]`.
#[cfg(feature = "bench-internals")]
pub fn pooled_buffers_in_class(class: usize) -> usize {
    RETAINED_BUFFERS[class].load(Ordering::Relaxed)
}

/// Consecutive below-peak returns while borrowers remain active before the
/// held peak target steps down by one power-of-two bracket.
const DECAY_RETURNS: usize = 16;

pub(crate) struct BufferPool {
    size: usize,
    retain: usize,
    max_retain: usize,
    in_use: AtomicUsize,
    peak_target: AtomicUsize,
    quiet_returns: AtomicUsize,
    free: Mutex<Vec<Box<[u8]>>>,
    /// Borrows served from `free`, and borrows that had to allocate: what
    /// says whether `retain` covers the borrowers asking at once. Kept for
    /// the tests and for the instruments, never in a shipped build.
    #[cfg(any(test, feature = "bench-internals"))]
    borrows: (AtomicUsize, AtomicUsize),
}

impl BufferPool {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const fn new(size: usize, retain: usize) -> Self {
        Self::adaptive(size, retain, retain)
    }

    /// Pool that keeps at least `retain` idle buffers, holds peak power-of-two
    /// retention up to `max_retain` across active micro-bursts, and trims
    /// excess buffers back to `retain` outside the lock once idle.
    pub(crate) const fn adaptive(size: usize, retain: usize, max_retain: usize) -> Self {
        let max_retain = if max_retain < retain {
            retain
        } else {
            max_retain
        };
        Self {
            size,
            retain,
            max_retain,
            in_use: AtomicUsize::new(0),
            peak_target: AtomicUsize::new(retain),
            quiet_returns: AtomicUsize::new(0),
            free: Mutex::new(Vec::new()),
            #[cfg(any(test, feature = "bench-internals"))]
            borrows: (AtomicUsize::new(0), AtomicUsize::new(0)),
        }
    }

    fn demand_target(&self, active: usize) -> usize {
        active
            .checked_next_power_of_two()
            .unwrap_or(self.max_retain)
            .clamp(self.retain, self.max_retain)
    }

    /// A buffer of `size` bytes whose contents are unspecified.
    pub(crate) fn take(&'static self) -> PooledBuffer {
        let new_active = self.in_use.fetch_add(1, Ordering::AcqRel) + 1;
        let demand = self.demand_target(new_active);
        let prev_peak = self.peak_target.fetch_max(demand, Ordering::AcqRel);
        if demand >= prev_peak {
            self.quiet_returns.store(0, Ordering::Release);
        }
        // The guard ends with its own statement. Held across the fallback it
        // would put a `size`-byte allocation and its zeroing inside the
        // critical section, which every other borrower waits behind, and a
        // pool whose free list is shorter than the borrowers asking at once
        // takes that path on every borrow.
        let free = self
            .free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        #[cfg(any(test, feature = "bench-internals"))]
        match &free {
            Some(_) => self.borrows.0.fetch_add(1, Ordering::Relaxed),
            None => self.borrows.1.fetch_add(1, Ordering::Relaxed),
        };
        #[cfg(feature = "bench-internals")]
        if free.is_some() {
            self.count_retained(1, AtomicUsize::fetch_sub);
        }
        let buffer = free.unwrap_or_else(|| vec![0; self.size].into_boxed_slice());
        PooledBuffer { pool: self, buffer }
    }

    /// Counts `buffers` into what the pools hold, or out of it.
    #[cfg(feature = "bench-internals")]
    fn count_retained(&self, buffers: usize, count: fn(&AtomicUsize, usize, Ordering) -> usize) {
        let class = (usize::BITS - (self.size - 1).leading_zeros()) as usize;
        count(&RETAINED_BYTES, buffers * self.size, Ordering::Relaxed);
        count(&RETAINED_BUFFERS[class], buffers, Ordering::Relaxed);
    }

    /// Buffers currently borrowed.
    #[cfg(test)]
    pub(crate) fn lent(&self) -> usize {
        self.in_use.load(Ordering::Relaxed)
    }

    /// Borrows served from the free list, and borrows that had to allocate
    /// and zero a whole buffer.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn borrows(&self) -> (usize, usize) {
        (
            self.borrows.0.load(Ordering::Relaxed),
            self.borrows.1.load(Ordering::Relaxed),
        )
    }

    /// Returned buffers waiting for a borrower.
    #[cfg(test)]
    pub(crate) fn retained(&self) -> usize {
        self.free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn give_back(&self, buffer: Box<[u8]>) {
        let active = self.in_use.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
        let held_target = if active > 0 {
            let instant_target = self.demand_target(active);
            let peak = self.peak_target.load(Ordering::Acquire);
            if instant_target >= peak {
                self.quiet_returns.store(0, Ordering::Release);
                instant_target
            } else if self.quiet_returns.fetch_add(1, Ordering::AcqRel) + 1 >= DECAY_RETURNS {
                let decayed = (peak / 2)
                    .max(instant_target)
                    .clamp(self.retain, self.max_retain);
                let _ = self.peak_target.compare_exchange(
                    peak,
                    decayed,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                self.quiet_returns.store(0, Ordering::Release);
                decayed
            } else {
                peak
            }
        } else {
            self.retain
        };
        let excess = {
            let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
            let target = if active == 0 && self.in_use.load(Ordering::Acquire) == 0 {
                self.peak_target.store(self.retain, Ordering::Release);
                self.quiet_returns.store(0, Ordering::Release);
                self.retain
            } else if active == 0 {
                self.peak_target.load(Ordering::Acquire).max(self.retain)
            } else {
                held_target
            };
            if free.len() < target {
                free.push(buffer);
                // Before the lock is released, so that the borrower who takes
                // this buffer back out never counts it down first.
                #[cfg(feature = "bench-internals")]
                self.count_retained(1, AtomicUsize::fetch_add);
                None
            } else if free.len() > target {
                let mut trimmed = free.split_off(target);
                #[cfg(feature = "bench-internals")]
                self.count_retained(trimmed.len(), AtomicUsize::fetch_sub);
                trimmed.push(buffer);
                Some(trimmed)
            } else {
                Some(vec![buffer])
            }
        };
        drop(excess);
    }
}

/// A borrowed buffer; dropping it returns it to its pool.
pub(crate) struct PooledBuffer {
    pool: &'static BufferPool,
    buffer: Box<[u8]>,
}

impl Deref for PooledBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buffer
    }
}

impl DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        self.pool.give_back(std::mem::take(&mut self.buffer));
    }
}

impl std::fmt::Debug for PooledBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledBuffer")
            .field("len", &self.buffer.len())
            .finish()
    }
}

/// Shared 64 KiB read-coalescing buffer size borrowed across TLS, REALITY,
/// and Shadowsocks stream readers so multi-record socket bursts drain in one
/// syscall while holding zero idle per-stream capacity.
pub(crate) const IO_READ_BUFFER_SIZE: usize = 64 * 1024;

static IO_READ_BUFFERS: BufferPool = BufferPool::adaptive(IO_READ_BUFFER_SIZE, 16, 256);

/// Acquires a pooled 64 KiB read-coalescing buffer from [`IO_READ_BUFFERS`].
pub(crate) fn acquire_io_read_buffer() -> PooledBuffer {
    IO_READ_BUFFERS.take()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_buffers_are_reused_up_to_the_retain_bound() {
        static POOL: BufferPool = BufferPool::new(16, 2);
        let buffers: Vec<_> = (0..3).map(|_| POOL.take()).collect();
        assert!(buffers.iter().all(|buffer| buffer.len() == 16));
        assert_eq!((POOL.lent(), POOL.retained()), (3, 0));

        drop(buffers);
        assert_eq!(POOL.lent(), 0);
        assert_eq!(
            POOL.retained(),
            2,
            "the third buffer goes back to the allocator"
        );

        let reused = POOL.take();
        assert_eq!(POOL.retained(), 1);
        drop(reused);
        assert_eq!(POOL.retained(), 2);

        // What the instruments read: three borrows found nothing to reuse
        // and had to allocate, the fourth was served from the free list.
        assert_eq!(POOL.borrows(), (1, 3));
    }

    #[test]
    fn adaptive_pool_scales_under_concurrency_and_shrinks_when_idle() {
        static POOL: BufferPool = BufferPool::adaptive(32, 2, 16);
        let mut held: Vec<_> = (0..12).map(|_| POOL.take()).collect();
        assert_eq!(POOL.lent(), 12);

        // While 8+ borrowers remain active, returned buffers stay cached above
        // the idle floor (`retain = 2`) up to the active power-of-two window.
        for _ in 0..4 {
            held.pop();
        }
        assert_eq!(POOL.lent(), 8);
        assert_eq!(POOL.retained(), 4);

        // Once the burst drains completely, retention trims back to `retain`.
        drop(held);
        assert_eq!(POOL.lent(), 0);
        assert_eq!(POOL.retained(), 2);
    }

    #[test]
    fn adaptive_pool_holds_peak_across_micro_bursts_and_decays_gradually() {
        static POOL: BufferPool = BufferPool::adaptive(64, 2, 16);
        let anchor = POOL.take();
        let burst: Vec<_> = (0..11).map(|_| POOL.take()).collect();
        assert_eq!(POOL.borrows(), (0, 12));

        // Dropping the 11-buffer burst while `anchor` remains active keeps all
        // 11 returned buffers cached at the 16-buffer peak bracket instead of
        // shrinking immediately and reallocating on the next wave.
        drop(burst);
        assert_eq!(POOL.lent(), 1);
        assert_eq!(POOL.retained(), 11);

        for _ in 0..4 {
            let wave: Vec<_> = (0..11).map(|_| POOL.take()).collect();
            drop(wave);
        }
        assert_eq!(
            POOL.borrows(),
            (44, 12),
            "zero new allocations across waves"
        );
        assert_eq!(POOL.retained(), 11);

        // Sustained low concurrency alongside `anchor` decays the held peak
        // step by step (`16 -> 8 -> 4 -> 2`) across `DECAY_RETURNS` windows.
        for _ in 0..8 {
            drop(POOL.take());
        }
        assert_eq!(POOL.retained(), 8);
        for _ in 0..DECAY_RETURNS {
            drop(POOL.take());
        }
        assert_eq!(POOL.retained(), 4);
        for _ in 0..DECAY_RETURNS {
            drop(POOL.take());
        }
        assert_eq!(POOL.retained(), 2);

        drop(anchor);
        assert_eq!(POOL.lent(), 0);
        assert_eq!(POOL.retained(), 2);
    }
}
