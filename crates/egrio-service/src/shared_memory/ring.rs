//! Lock-free SPSC packet rings over a shared-memory mapping between the
//! authenticated desktop client and `egrio-service`.
//!
//! All accesses to cross-process writable shared memory go through raw field
//! pointer projections onto atomic types (`AtomicU64`, `AtomicU32`,
//! `AtomicU8`) or one-time raw pointer reads/writes during bind/initialize;
//! no Rust shared reference (`&ChannelHeader`, `&RingControl`, `&[u8]`) to
//! shared memory is ever formed. Each side keeps its own authoritative
//! cursors in process-private memory and validates the peer's cursors and
//! descriptors on every read.

use std::fmt;
use std::mem::{align_of, size_of};
use std::ptr::{self, NonNull};
use std::sync::atomic::{fence, AtomicU64, AtomicU8, Ordering};

use uuid::Uuid;

use super::abi::{
    ChannelHeader, ChannelLayout, PacketDescriptor, RingControl, CACHE_LINE_BYTES,
    CHANNEL_ABI_MAJOR, CHANNEL_ABI_MINOR, CHANNEL_MAGIC,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingError {
    WouldBlock,
    Cancelled,
    PacketTooLarge,
    InvalidHeader,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RingPop {
    pub packet: Vec<u8>,
    pub sequence: u64,
}

impl RingPop {
    pub fn packet(&self) -> &[u8] {
        &self.packet
    }
}

/// The consumer's next packet, validated from the tail descriptor slot into
/// process-private values without copying payload bytes yet: `copy_peeked`
/// reads straight into its destination and `commit_peek` releases the slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingPeek {
    pub sequence: u64,
    payload_position: u64,
    len: u32,
}

impl RingPeek {
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ChannelBinding {
    base: NonNull<u8>,
    layout: ChannelLayout,
    channel_id: Uuid,
}

unsafe impl Send for ChannelBinding {}
unsafe impl Sync for ChannelBinding {}

impl ChannelBinding {
    /// Bind an externally owned mapping after validating its ABI header once
    /// into process-private values.
    ///
    /// # Safety
    /// `base..base+len` must remain mapped and writable for every
    /// [`RingProducer`] and [`RingConsumer`] derived from this binding, and
    /// the two endpoints must preserve SPSC ownership of each ring.
    pub unsafe fn from_raw(base: *mut u8, len: usize) -> Result<Self, RingError> {
        let Some(non_null) = NonNull::new(base) else {
            return Err(RingError::InvalidHeader);
        };
        if !(base as usize).is_multiple_of(CACHE_LINE_BYTES) || len < size_of::<ChannelHeader>() {
            return Err(RingError::InvalidHeader);
        }
        let (layout, channel_id) = validate_raw_header(base.cast::<ChannelHeader>(), len)?;
        Ok(Self {
            base: non_null,
            layout,
            channel_id,
        })
    }

    /// Initialize a newly created external mapping and bind it directly from
    /// the caller's authoritative `layout` and `channel_id` without re-reading
    /// shared memory.
    ///
    /// # Safety
    /// The caller must own a writable mapping of `layout.mapping_len()` bytes
    /// and keep it mapped as described by [`Self::from_raw`].
    pub unsafe fn initialize(
        base: *mut u8,
        len: usize,
        layout: ChannelLayout,
        channel_id: Uuid,
    ) -> Result<Self, RingError> {
        if len != layout.mapping_len() || !(base as usize).is_multiple_of(CACHE_LINE_BYTES) {
            return Err(RingError::InvalidHeader);
        }
        let Some(non_null) = NonNull::new(base) else {
            return Err(RingError::InvalidHeader);
        };
        initialize_raw(base, layout, channel_id);
        Ok(Self {
            base: non_null,
            layout,
            channel_id,
        })
    }

    pub fn rx_producer(&self) -> RingProducer {
        unsafe { RingProducer::new(self.base.as_ptr(), self.layout, true) }
    }

    pub fn rx_consumer(&self) -> RingConsumer {
        unsafe { RingConsumer::new(self.base.as_ptr(), self.layout, true) }
    }

    pub fn tx_producer(&self) -> RingProducer {
        unsafe { RingProducer::new(self.base.as_ptr(), self.layout, false) }
    }

    pub fn tx_consumer(&self) -> RingConsumer {
        unsafe { RingConsumer::new(self.base.as_ptr(), self.layout, false) }
    }

    pub const fn layout(&self) -> ChannelLayout {
        self.layout
    }

    pub const fn channel_id(&self) -> Uuid {
        self.channel_id
    }
}

/// Producer endpoint of one SPSC packet ring with process-private cursors and
/// cached consumer tail observations.
pub struct RingProducer {
    control: NonNull<RingControl>,
    descriptors: NonNull<PacketDescriptor>,
    payload: NonNull<u8>,
    descriptor_count: u64,
    descriptor_mask: usize,
    payload_capacity: usize,
    payload_mask: usize,
    max_packet_bytes: u32,
    head: u64,
    payload_head: u64,
    observed_tail: u64,
    observed_payload_tail: u64,
}

unsafe impl Send for RingProducer {}
unsafe impl Sync for RingProducer {}

impl fmt::Debug for RingProducer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingProducer")
            .field("descriptor_count", &self.descriptor_count)
            .field("payload_capacity", &self.payload_capacity)
            .field("head", &self.head)
            .field("payload_head", &self.payload_head)
            .finish()
    }
}

impl RingProducer {
    unsafe fn new(base: *mut u8, layout: ChannelLayout, rx: bool) -> Self {
        let (control, descriptors, payload) = ring_offsets(layout, rx);
        let descriptor_count = layout.descriptor_count() as usize;
        let payload_capacity = layout.payload_arena_bytes() as usize;
        Self {
            control: NonNull::new_unchecked(base.add(control).cast()),
            descriptors: NonNull::new_unchecked(base.add(descriptors).cast()),
            payload: NonNull::new_unchecked(base.add(payload)),
            descriptor_count: descriptor_count as u64,
            descriptor_mask: descriptor_count - 1,
            payload_capacity,
            payload_mask: payload_capacity - 1,
            max_packet_bytes: layout.max_packet_bytes(),
            head: 0,
            payload_head: 0,
            observed_tail: 0,
            observed_payload_tail: 0,
        }
    }

    #[inline]
    fn descriptor_head(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).producer.descriptor_head) }
    }

    #[inline]
    fn payload_head_atomic(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).producer.payload_head) }
    }

    #[inline]
    fn descriptor_tail(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).consumer.descriptor_tail) }
    }

    #[inline]
    fn payload_tail(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).consumer.payload_tail) }
    }

    #[inline]
    fn consumer_waiting(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).wait.consumer_waiting) }
    }

    #[inline]
    fn producer_waiting(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).wait.producer_waiting) }
    }

    pub fn try_push(&mut self, packet: &[u8]) -> Result<(), RingError> {
        self.try_push_parts(&[packet])
    }

    /// Pushes one packet given as consecutive parts, writing payload bytes and
    /// descriptor fields through atomic operations before publishing the new
    /// producer cursors.
    pub fn try_push_parts(&mut self, parts: &[&[u8]]) -> Result<(), RingError> {
        let total: usize = parts.iter().map(|part| part.len()).sum();
        if total == 0 || total > self.max_packet_bytes as usize {
            return Err(RingError::PacketTooLarge);
        }
        let len = total as u64;
        let capacity = self.payload_capacity as u64;
        let cached_descriptors = self.head.wrapping_sub(self.observed_tail);
        let cached_payload = self.payload_head.wrapping_sub(self.observed_payload_tail);
        if cached_descriptors >= self.descriptor_count
            || len > capacity.saturating_sub(cached_payload)
        {
            let tail = self.descriptor_tail().load(Ordering::Acquire);
            let payload_tail = self.payload_tail().load(Ordering::Acquire);
            let descriptor_used = self.head.wrapping_sub(tail);
            let payload_used = self.payload_head.wrapping_sub(payload_tail);
            if descriptor_used > self.descriptor_count || payload_used > capacity {
                return Err(RingError::InvalidHeader);
            }
            self.observed_tail = tail;
            self.observed_payload_tail = payload_tail;
            if descriptor_used >= self.descriptor_count || len > capacity - payload_used {
                return Err(RingError::WouldBlock);
            }
        }
        let mut offset = (self.payload_head as usize) & self.payload_mask;
        for part in parts {
            if !part.is_empty() {
                unsafe {
                    copy_into_ring(self.payload.as_ptr(), self.payload_capacity, offset, part);
                }
                offset = (offset + part.len()) & self.payload_mask;
            }
        }
        let slot = (self.head as usize) & self.descriptor_mask;
        unsafe {
            let descriptor = self.descriptors.as_ptr().add(slot);
            (&*ptr::addr_of!((*descriptor).sequence)).store(self.head, Ordering::Relaxed);
            (&*ptr::addr_of!((*descriptor).payload_position))
                .store(self.payload_head, Ordering::Relaxed);
            (&*ptr::addr_of!((*descriptor).payload_len)).store(total as u32, Ordering::Relaxed);
            (&*ptr::addr_of!((*descriptor).flags)).store(0, Ordering::Relaxed);
        }
        let next_payload_head = self.payload_head.wrapping_add(len);
        let next_head = self.head.wrapping_add(1);
        self.payload_head_atomic()
            .store(next_payload_head, Ordering::Release);
        self.descriptor_head().store(next_head, Ordering::Release);
        self.payload_head = next_payload_head;
        self.head = next_head;
        Ok(())
    }

    /// Whether the consumer has committed every packet pushed so far.
    pub fn is_empty(&self) -> Result<bool, RingError> {
        let tail = self.descriptor_tail().load(Ordering::Acquire);
        let used = self.head.wrapping_sub(tail);
        if used > self.descriptor_count {
            return Err(RingError::InvalidHeader);
        }
        Ok(used == 0)
    }

    /// Producer side, after pushing one or more packets: whether the consumer
    /// waits and must be signaled. Clears the flag so one push batch signals
    /// per wait.
    pub fn consumer_needs_wake(&self) -> bool {
        fence(Ordering::SeqCst);
        let waiting = self.consumer_waiting();
        waiting.load(Ordering::Relaxed) != 0 && waiting.swap(0, Ordering::SeqCst) != 0
    }

    /// Producer side, before parking on the space event: raises
    /// `producer_waiting` and returns whether the ring is still above the low
    /// watermark. On `false` space returned (or peer cursors are corrupt) and
    /// the caller retries instead of parking.
    pub fn begin_producer_wait(&mut self) -> bool {
        self.producer_waiting().store(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let park = !self.drained_to_low_watermark();
        if !park {
            self.producer_waiting().store(0, Ordering::Relaxed);
        }
        park
    }

    /// Clears `producer_waiting` when a park is aborted before sleeping.
    pub fn cancel_producer_wait(&self) {
        self.producer_waiting().store(0, Ordering::Relaxed);
    }

    /// Non-blocking user-space check of whether the ring has drained to its low
    /// watermark without raising `producer_waiting` or issuing a `SeqCst` fence.
    pub fn is_ready_for_write(&mut self) -> bool {
        self.drained_to_low_watermark()
    }

    fn drained_to_low_watermark(&mut self) -> bool {
        let tail = self.descriptor_tail().load(Ordering::Acquire);
        let payload_tail = self.payload_tail().load(Ordering::Acquire);
        let descriptors = self.head.wrapping_sub(tail);
        let payload = self.payload_head.wrapping_sub(payload_tail);
        let capacity = self.payload_capacity as u64;
        if descriptors > self.descriptor_count || payload > capacity {
            // Do not park on a corrupted peer cursor; let the next push fail
            // with `RingError::InvalidHeader`.
            return true;
        }
        self.observed_tail = tail;
        self.observed_payload_tail = payload_tail;
        let payload_mark = (capacity / 2).min(capacity - u64::from(self.max_packet_bytes));
        descriptors <= self.descriptor_count / 2 && payload <= payload_mark
    }
}

/// Consumer endpoint of one SPSC packet ring with process-private cursors.
pub struct RingConsumer {
    control: NonNull<RingControl>,
    descriptors: NonNull<PacketDescriptor>,
    payload: NonNull<u8>,
    descriptor_count: u64,
    descriptor_mask: usize,
    payload_capacity: usize,
    payload_mask: usize,
    max_packet_bytes: u32,
    tail: u64,
    payload_tail: u64,
}

unsafe impl Send for RingConsumer {}
unsafe impl Sync for RingConsumer {}

impl fmt::Debug for RingConsumer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingConsumer")
            .field("descriptor_count", &self.descriptor_count)
            .field("payload_capacity", &self.payload_capacity)
            .field("tail", &self.tail)
            .field("payload_tail", &self.payload_tail)
            .finish()
    }
}

impl RingConsumer {
    unsafe fn new(base: *mut u8, layout: ChannelLayout, rx: bool) -> Self {
        let (control, descriptors, payload) = ring_offsets(layout, rx);
        let descriptor_count = layout.descriptor_count() as usize;
        let payload_capacity = layout.payload_arena_bytes() as usize;
        Self {
            control: NonNull::new_unchecked(base.add(control).cast()),
            descriptors: NonNull::new_unchecked(base.add(descriptors).cast()),
            payload: NonNull::new_unchecked(base.add(payload)),
            descriptor_count: descriptor_count as u64,
            descriptor_mask: descriptor_count - 1,
            payload_capacity,
            payload_mask: payload_capacity - 1,
            max_packet_bytes: layout.max_packet_bytes(),
            tail: 0,
            payload_tail: 0,
        }
    }

    #[inline]
    fn descriptor_head(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).producer.descriptor_head) }
    }

    #[inline]
    fn payload_head(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).producer.payload_head) }
    }

    #[inline]
    fn descriptor_tail(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).consumer.descriptor_tail) }
    }

    #[inline]
    fn payload_tail_atomic(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).consumer.payload_tail) }
    }

    #[inline]
    fn consumer_waiting(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).wait.consumer_waiting) }
    }

    #[inline]
    fn producer_waiting(&self) -> &AtomicU64 {
        unsafe { &*ptr::addr_of!((*self.control.as_ptr()).wait.producer_waiting) }
    }

    pub fn try_pop(&mut self) -> Result<RingPop, RingError> {
        let peek = self.try_peek()?;
        let mut packet = Vec::with_capacity(peek.len());
        // SAFETY: `copy_peeked_to` initializes all `peek.len()` bytes before `set_len`.
        unsafe {
            self.copy_peeked_to(&peek, packet.as_mut_ptr(), peek.len());
            packet.set_len(peek.len());
        }
        self.commit_peek(&peek);
        Ok(RingPop {
            packet,
            sequence: peek.sequence,
        })
    }

    /// Pops the next queued packet directly into `destination` without
    /// allocating a `Vec<u8>`, returning the packet's byte length.
    pub fn try_pop_into(&mut self, destination: &mut [u8]) -> Result<usize, RingError> {
        let peek = self.try_peek()?;
        let len = peek.len();
        if destination.len() < len {
            return Err(RingError::PacketTooLarge);
        }
        self.copy_peeked(&peek, &mut destination[..len]);
        self.commit_peek(&peek);
        Ok(len)
    }

    /// Non-blocking user-space check of whether at least one descriptor is
    /// ready to pop without raising `consumer_waiting` or issuing a `SeqCst`
    /// fence.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.descriptor_head().load(Ordering::Acquire) != self.tail
    }

    pub fn try_peek(&mut self) -> Result<RingPeek, RingError> {
        let head = self.descriptor_head().load(Ordering::Acquire);
        if head == self.tail {
            return Err(RingError::WouldBlock);
        }
        let descriptor_used = head.wrapping_sub(self.tail);
        if descriptor_used > self.descriptor_count {
            return Err(RingError::InvalidHeader);
        }
        let payload_head = self.payload_head().load(Ordering::Acquire);
        let payload_used = payload_head.wrapping_sub(self.payload_tail);
        if payload_used > self.payload_capacity as u64 {
            return Err(RingError::InvalidHeader);
        }
        let slot = (self.tail as usize) & self.descriptor_mask;
        let (seq, pos, len) = unsafe {
            let descriptor = self.descriptors.as_ptr().add(slot);
            (
                (&*ptr::addr_of!((*descriptor).sequence)).load(Ordering::Relaxed),
                (&*ptr::addr_of!((*descriptor).payload_position)).load(Ordering::Relaxed),
                (&*ptr::addr_of!((*descriptor).payload_len)).load(Ordering::Relaxed),
            )
        };
        if seq != self.tail
            || pos != self.payload_tail
            || len == 0
            || len > self.max_packet_bytes
            || u64::from(len) > payload_used
        {
            return Err(RingError::InvalidHeader);
        }
        Ok(RingPeek {
            sequence: self.tail,
            payload_position: self.payload_tail,
            len,
        })
    }

    /// Copies the peeked packet into `destination` using atomic reads; the
    /// packet stays queued until [`Self::commit_peek`].
    pub fn copy_peeked(&self, peek: &RingPeek, destination: &mut [u8]) {
        debug_assert_eq!(destination.len(), peek.len(), "peeked packet length");
        let len = destination.len().min(peek.len());
        // SAFETY: `destination` holds at least `len` writable bytes and
        // `peek.len` was validated against `max_packet_bytes` and `payload_capacity`.
        unsafe { self.copy_peeked_to(peek, destination.as_mut_ptr(), len) }
    }

    /// # Safety
    /// `destination` must be valid for `len` byte writes, with `len <= peek.len()`.
    unsafe fn copy_peeked_to(&self, peek: &RingPeek, destination: *mut u8, len: usize) {
        copy_from_ring(
            self.payload.as_ptr(),
            self.payload_capacity,
            self.payload_mask,
            peek.payload_position,
            len,
            destination,
        )
    }

    pub fn commit_peek(&mut self, peek: &RingPeek) {
        debug_assert_eq!(peek.sequence, self.tail);
        debug_assert_eq!(peek.payload_position, self.payload_tail);
        let next_payload_tail = self.payload_tail.wrapping_add(u64::from(peek.len));
        let next_tail = self.tail.wrapping_add(1);
        self.payload_tail_atomic()
            .store(next_payload_tail, Ordering::Release);
        self.descriptor_tail().store(next_tail, Ordering::Release);
        self.payload_tail = next_payload_tail;
        self.tail = next_tail;
    }

    /// Consumer side, before parking on the data event: raises
    /// `consumer_waiting` and returns whether the ring is still empty. On
    /// `false` data arrived meanwhile and the caller pops instead of parking.
    pub fn begin_consumer_wait(&self) -> bool {
        self.consumer_waiting().store(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let empty = self.descriptor_head().load(Ordering::Acquire) == self.tail;
        if !empty {
            self.consumer_waiting().store(0, Ordering::Relaxed);
        }
        empty
    }

    /// Clears `consumer_waiting` when a park is aborted before sleeping (for
    /// example when write readiness is already satisfied).
    pub fn cancel_consumer_wait(&self) {
        self.consumer_waiting().store(0, Ordering::Relaxed);
    }

    /// Consumer side, after popping one or more packets: whether a waiting
    /// producer must be signaled once the ring drained to the low watermark.
    pub fn producer_needs_wake(&self) -> bool {
        fence(Ordering::SeqCst);
        let waiting = self.producer_waiting();
        waiting.load(Ordering::Relaxed) != 0
            && self.drained_to_low_watermark()
            && waiting.swap(0, Ordering::SeqCst) != 0
    }

    fn drained_to_low_watermark(&self) -> bool {
        let head = self.descriptor_head().load(Ordering::Acquire);
        let payload_head = self.payload_head().load(Ordering::Acquire);
        let descriptors = head.wrapping_sub(self.tail);
        let payload = payload_head.wrapping_sub(self.payload_tail);
        let capacity = self.payload_capacity as u64;
        let payload_mark = (capacity / 2).min(capacity - u64::from(self.max_packet_bytes));
        descriptors <= self.descriptor_count / 2 && payload <= payload_mark
    }
}

fn ring_offsets(layout: ChannelLayout, rx: bool) -> (usize, usize, usize) {
    if rx {
        (
            layout.rx_ring_header_offset(),
            layout.rx_descriptors_offset(),
            layout.rx_payload_offset(),
        )
    } else {
        (
            layout.tx_ring_header_offset(),
            layout.tx_descriptors_offset(),
            layout.tx_payload_offset(),
        )
    }
}

unsafe fn initialize_raw(base: *mut u8, layout: ChannelLayout, channel_id: Uuid) {
    let header = base.cast::<ChannelHeader>();
    ptr::addr_of_mut!((*header).magic).write(CHANNEL_MAGIC);
    ptr::addr_of_mut!((*header).abi_major).write(CHANNEL_ABI_MAJOR);
    ptr::addr_of_mut!((*header).abi_minor).write(CHANNEL_ABI_MINOR);
    ptr::addr_of_mut!((*header).header_size).write(size_of::<ChannelHeader>() as u32);
    ptr::addr_of_mut!((*header).mapping_len).write(layout.mapping_len() as u64);
    ptr::addr_of_mut!((*header).channel_id).write(*channel_id.as_bytes());
    ptr::addr_of_mut!((*header).descriptor_count).write(layout.descriptor_count());
    ptr::addr_of_mut!((*header).max_packet_bytes).write(layout.max_packet_bytes());
    ptr::addr_of_mut!((*header).payload_arena_bytes).write(layout.payload_arena_bytes());
    ptr::addr_of_mut!((*header).rx_ring_header_offset).write(layout.rx_ring_header_offset() as u64);
    ptr::addr_of_mut!((*header).rx_descriptors_offset).write(layout.rx_descriptors_offset() as u64);
    ptr::addr_of_mut!((*header).rx_payload_offset).write(layout.rx_payload_offset() as u64);
    ptr::addr_of_mut!((*header).tx_ring_header_offset).write(layout.tx_ring_header_offset() as u64);
    ptr::addr_of_mut!((*header).tx_descriptors_offset).write(layout.tx_descriptors_offset() as u64);
    ptr::addr_of_mut!((*header).tx_payload_offset).write(layout.tx_payload_offset() as u64);

    initialize_ring_control(base.add(layout.rx_ring_header_offset()).cast());
    initialize_ring_control(base.add(layout.tx_ring_header_offset()).cast());
}

unsafe fn initialize_ring_control(control: *mut RingControl) {
    (&*ptr::addr_of!((*control).producer.descriptor_head)).store(0, Ordering::Relaxed);
    (&*ptr::addr_of!((*control).producer.payload_head)).store(0, Ordering::Relaxed);
    (&*ptr::addr_of!((*control).consumer.descriptor_tail)).store(0, Ordering::Relaxed);
    (&*ptr::addr_of!((*control).consumer.payload_tail)).store(0, Ordering::Relaxed);
    (&*ptr::addr_of!((*control).wait.consumer_waiting)).store(0, Ordering::Relaxed);
    (&*ptr::addr_of!((*control).wait.producer_waiting)).store(0, Ordering::Relaxed);
}

unsafe fn validate_raw_header(
    header: *const ChannelHeader,
    len: usize,
) -> Result<(ChannelLayout, Uuid), RingError> {
    let magic = ptr::addr_of!((*header).magic).read_unaligned();
    let abi_major = ptr::addr_of!((*header).abi_major).read_unaligned();
    let abi_minor = ptr::addr_of!((*header).abi_minor).read_unaligned();
    let header_size = ptr::addr_of!((*header).header_size).read_unaligned();
    let mapping_len = ptr::addr_of!((*header).mapping_len).read_unaligned();
    let channel_id = ptr::addr_of!((*header).channel_id).read_unaligned();
    let descriptor_count = ptr::addr_of!((*header).descriptor_count).read_unaligned();
    let max_packet_bytes = ptr::addr_of!((*header).max_packet_bytes).read_unaligned();
    let payload_arena_bytes = ptr::addr_of!((*header).payload_arena_bytes).read_unaligned();
    let rx_ring_header_offset = ptr::addr_of!((*header).rx_ring_header_offset).read_unaligned();
    let rx_descriptors_offset = ptr::addr_of!((*header).rx_descriptors_offset).read_unaligned();
    let rx_payload_offset = ptr::addr_of!((*header).rx_payload_offset).read_unaligned();
    let tx_ring_header_offset = ptr::addr_of!((*header).tx_ring_header_offset).read_unaligned();
    let tx_descriptors_offset = ptr::addr_of!((*header).tx_descriptors_offset).read_unaligned();
    let tx_payload_offset = ptr::addr_of!((*header).tx_payload_offset).read_unaligned();

    if magic != CHANNEL_MAGIC
        || abi_major != CHANNEL_ABI_MAJOR
        || abi_minor > CHANNEL_ABI_MINOR
        || header_size as usize != size_of::<ChannelHeader>()
    {
        return Err(RingError::InvalidHeader);
    }
    let layout = ChannelLayout::new(descriptor_count, payload_arena_bytes, max_packet_bytes)
        .map_err(|_| RingError::InvalidHeader)?;
    if mapping_len != len as u64
        || layout.mapping_len() != len
        || rx_ring_header_offset != layout.rx_ring_header_offset() as u64
        || rx_descriptors_offset != layout.rx_descriptors_offset() as u64
        || rx_payload_offset != layout.rx_payload_offset() as u64
        || tx_ring_header_offset != layout.tx_ring_header_offset() as u64
        || tx_descriptors_offset != layout.tx_descriptors_offset() as u64
        || tx_payload_offset != layout.tx_payload_offset() as u64
    {
        return Err(RingError::InvalidHeader);
    }
    Ok((layout, Uuid::from_bytes(channel_id)))
}

unsafe fn copy_into_ring(base: *mut u8, capacity: usize, offset: usize, bytes: &[u8]) {
    debug_assert!((base as usize).is_multiple_of(align_of::<AtomicU64>()));
    let first = bytes.len().min(capacity - offset);
    atomic_write_segment(base.add(offset), &bytes[..first]);
    if first < bytes.len() {
        atomic_write_segment(base, &bytes[first..]);
    }
}

unsafe fn copy_from_ring(
    base: *mut u8,
    capacity: usize,
    mask: usize,
    position: u64,
    len: usize,
    destination: *mut u8,
) {
    debug_assert!((base as usize).is_multiple_of(align_of::<AtomicU64>()));
    let offset = (position as usize) & mask;
    let first = len.min(capacity - offset);
    atomic_read_segment(base.add(offset), destination, first);
    if first < len {
        atomic_read_segment(base, destination.add(first), len - first);
    }
}

unsafe fn atomic_write_segment(ring_dst: *mut u8, src: &[u8]) {
    let misalign = (ring_dst as usize) & (align_of::<AtomicU64>() - 1);
    let head_bytes = if misalign == 0 {
        0
    } else {
        (align_of::<AtomicU64>() - misalign).min(src.len())
    };
    for index in 0..head_bytes {
        AtomicU8::from_ptr(ring_dst.add(index)).store(src[index], Ordering::Relaxed);
    }
    let rem = &src[head_bytes..];
    let aligned_dst = ring_dst.add(head_bytes);
    let word_count = rem.len() / size_of::<u64>();
    for word_index in 0..word_count {
        let byte_offset = word_index * size_of::<u64>();
        let mut word_bytes = [0u8; size_of::<u64>()];
        word_bytes.copy_from_slice(&rem[byte_offset..byte_offset + size_of::<u64>()]);
        let word = u64::from_ne_bytes(word_bytes);
        debug_assert!(
            (aligned_dst.add(byte_offset) as usize).is_multiple_of(align_of::<AtomicU64>())
        );
        AtomicU64::from_ptr(aligned_dst.add(byte_offset).cast::<u64>())
            .store(word, Ordering::Relaxed);
    }
    let tail_start = word_count * size_of::<u64>();
    for index in tail_start..rem.len() {
        AtomicU8::from_ptr(aligned_dst.add(index)).store(rem[index], Ordering::Relaxed);
    }
}

unsafe fn atomic_read_segment(ring_src: *mut u8, dst: *mut u8, len: usize) {
    let misalign = (ring_src as usize) & (align_of::<AtomicU64>() - 1);
    let head_bytes = if misalign == 0 {
        0
    } else {
        (align_of::<AtomicU64>() - misalign).min(len)
    };
    for index in 0..head_bytes {
        let byte = AtomicU8::from_ptr(ring_src.add(index)).load(Ordering::Relaxed);
        dst.add(index).write(byte);
    }
    let rem_len = len - head_bytes;
    let aligned_src = ring_src.add(head_bytes);
    let aligned_dst = dst.add(head_bytes);
    let word_count = rem_len / size_of::<u64>();
    for word_index in 0..word_count {
        let byte_offset = word_index * size_of::<u64>();
        debug_assert!(
            (aligned_src.add(byte_offset) as usize).is_multiple_of(align_of::<AtomicU64>())
        );
        let word =
            AtomicU64::from_ptr(aligned_src.add(byte_offset).cast::<u64>()).load(Ordering::Relaxed);
        aligned_dst
            .add(byte_offset)
            .cast::<[u8; size_of::<u64>()]>()
            .write(word.to_ne_bytes());
    }
    let tail_start = word_count * size_of::<u64>();
    for index in tail_start..rem_len {
        let byte = AtomicU8::from_ptr(aligned_src.add(index)).load(Ordering::Relaxed);
        aligned_dst.add(index).write(byte);
    }
}

#[cfg(test)]
mod tests {
    use std::alloc::{alloc_zeroed, dealloc, Layout};

    use super::super::abi::MAX_PACKET_BYTES;
    use super::*;

    struct TestChannel {
        base: NonNull<u8>,
        allocation: Layout,
        binding: ChannelBinding,
    }

    impl TestChannel {
        fn new(layout: ChannelLayout, channel_id: Uuid) -> Self {
            let allocation =
                Layout::from_size_align(layout.mapping_len(), CACHE_LINE_BYTES).unwrap();
            let base = NonNull::new(unsafe { alloc_zeroed(allocation) }).unwrap();
            let binding = unsafe {
                ChannelBinding::initialize(base.as_ptr(), layout.mapping_len(), layout, channel_id)
            }
            .unwrap();
            Self {
                base,
                allocation,
                binding,
            }
        }

        const fn binding(&self) -> ChannelBinding {
            self.binding
        }
    }

    impl Drop for TestChannel {
        fn drop(&mut self) {
            unsafe { dealloc(self.base.as_ptr(), self.allocation) }
        }
    }

    #[test]
    fn atomic_ring_copy_handles_odd_offsets_wraparound_splits_and_max_packets() {
        // Test every alignment remainder (0..8) and every length (1..=64) across wraparound.
        let layout = ChannelLayout::new(8, 64, 64).unwrap();
        let memory = TestChannel::new(layout, Uuid::from_u128(11));
        let binding = memory.binding();
        let mut producer = binding.rx_producer();
        let mut consumer = binding.rx_consumer();

        for step in 1usize..=64 {
            let payload: Vec<u8> = (0..step)
                .map(|idx| ((step * 37 + idx * 13 + 5) & 0xff) as u8)
                .collect();
            if step % 3 == 0 && step >= 3 {
                let split1 = step / 3;
                let split2 = (step * 2) / 3;
                producer
                    .try_push_parts(&[
                        &payload[..split1],
                        &payload[split1..split2],
                        &payload[split2..],
                    ])
                    .unwrap();
            } else {
                producer.try_push(&payload).unwrap();
            }
            let popped = consumer.try_pop().unwrap();
            assert_eq!(popped.packet(), payload.as_slice(), "failed at step {step}");
        }

        // Max-size packet (65_535 bytes) starting at an odd wraparound offset.
        let standard = ChannelLayout::new(4, 128 * 1024, MAX_PACKET_BYTES).unwrap();
        let max_mem = TestChannel::new(standard, Uuid::from_u128(12));
        let max_binding = max_mem.binding();
        let mut max_prod = max_binding.tx_producer();
        let mut max_cons = max_binding.tx_consumer();

        let primer = vec![0xaa; 99_997]; // 99_997 > 65_535, push in two parts via two packets
        max_prod.try_push(&primer[..50_003]).unwrap();
        assert_eq!(max_cons.try_pop().unwrap().len_check(), 50_003);
        max_prod.try_push(&primer[..49_994]).unwrap();
        assert_eq!(max_cons.try_pop().unwrap().len_check(), 49_994);

        // Now payload_head == 99_997 (odd offset % 8 == 5), so a 65_535-byte
        // packet wraps across the 131_072-byte arena end!
        let max_packet: Vec<u8> = (0..MAX_PACKET_BYTES as usize)
            .map(|idx| ((idx * 31 + 17) & 0xff) as u8)
            .collect();
        max_prod
            .try_push_parts(&[&max_packet[..31_111], &max_packet[31_111..]])
            .unwrap();
        let popped = max_cons.try_pop().unwrap();
        assert_eq!(popped.packet(), max_packet.as_slice());
    }

    trait PopLen {
        fn len_check(&self) -> usize;
    }

    impl PopLen for RingPop {
        fn len_check(&self) -> usize {
            self.packet.len()
        }
    }

    #[test]
    fn consumer_and_producer_reject_corrupted_shared_memory_cursors_and_descriptors() {
        let layout = ChannelLayout::new(4, 64, 32).unwrap();
        let memory = TestChannel::new(layout, Uuid::from_u128(21));
        let binding = memory.binding();
        let mut producer = binding.tx_producer();
        let mut consumer = binding.tx_consumer();

        // While `descriptor_head == tail`, an in-flight `payload_head` store from a
        // preempted producer yields `WouldBlock`; once `descriptor_head` advances,
        // `payload_head` exceeding `payload_capacity` yields `InvalidHeader`.
        consumer.payload_head().store(8, Ordering::Release);
        assert_eq!(consumer.try_peek().unwrap_err(), RingError::WouldBlock);
        consumer.payload_head().store(65, Ordering::Release);
        consumer.descriptor_head().store(1, Ordering::Release);
        assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);
        consumer.descriptor_head().store(0, Ordering::Release);
        consumer.payload_head().store(0, Ordering::Release);
        assert_eq!(consumer.try_peek().unwrap_err(), RingError::WouldBlock);

        // Descriptor head further ahead than descriptor_count -> InvalidHeader.
        consumer.descriptor_head().store(5, Ordering::Release);
        assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);
        consumer.descriptor_head().store(0, Ordering::Release);

        // Push one valid packet, then corrupt each descriptor invariant in turn.
        producer.try_push(&[1, 2, 3, 4]).unwrap();
        unsafe {
            let slot0 = consumer.descriptors.as_ptr();
            // Wrong sequence
            (&*ptr::addr_of!((*slot0).sequence)).store(99, Ordering::Relaxed);
            assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);
            (&*ptr::addr_of!((*slot0).sequence)).store(0, Ordering::Relaxed);

            // Wrong payload_position
            (&*ptr::addr_of!((*slot0).payload_position)).store(4, Ordering::Relaxed);
            assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);
            (&*ptr::addr_of!((*slot0).payload_position)).store(0, Ordering::Relaxed);

            // Zero payload_len
            (&*ptr::addr_of!((*slot0).payload_len)).store(0, Ordering::Relaxed);
            assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);

            // payload_len > max_packet_bytes
            (&*ptr::addr_of!((*slot0).payload_len)).store(33, Ordering::Relaxed);
            assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);

            // payload_len > payload_head - payload_tail (4)
            (&*ptr::addr_of!((*slot0).payload_len)).store(8, Ordering::Relaxed);
            assert_eq!(consumer.try_peek().unwrap_err(), RingError::InvalidHeader);
            (&*ptr::addr_of!((*slot0).payload_len)).store(4, Ordering::Relaxed);
        }
        assert_eq!(consumer.try_pop().unwrap().packet(), &[1, 2, 3, 4]);

        // Corrupt consumer tail ahead of producer head (head == 1) -> producer detects InvalidHeader
        // once it reloads tail, and `begin_producer_wait` refuses to park forever.
        for _ in 0..3 {
            producer.try_push(&[7; 8]).unwrap();
        }
        // Ring now has 3 of 4 descriptors and 24 of 64 bytes; push one more to fill descriptors.
        producer.try_push(&[8; 8]).unwrap();
        consumer.descriptor_tail().store(99, Ordering::Release);
        assert_eq!(
            producer.try_push(&[9]).unwrap_err(),
            RingError::InvalidHeader
        );
        assert!(!producer.begin_producer_wait());
    }
}
