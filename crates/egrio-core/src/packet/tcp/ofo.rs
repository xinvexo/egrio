//! Bounded out-of-order TCP payload reassembly and SACK span tracking.
//!
//! Large segments stay zero-copy slices of the packet buffers that carried
//! them; adjacent small segments (`<= SMALL_PAYLOAD`) coalesce into contiguous
//! buffers up to `SMALL_COALESCE_CAP` so bursts of tiny segments neither bloat
//! per-entry overhead nor consume the segment cap. When full, a lower-offset
//! segment filling an earlier hole evicts the highest-offset tail segment.
//! Contiguous SACK spans (RFC 2018 section 4) are cached inline whenever the
//! queue changes so building outgoing headers takes `O(1)` time and zero heap
//! allocations.

use std::collections::BTreeMap;
use std::ops::Bound;

use bytes::{Bytes, BytesMut};

use super::segment::SackBlocks;
use super::seq::Seq;
use super::stream::SMALL_PAYLOAD;

/// Maximum size of a coalesced run of small out-of-order segments.
const SMALL_COALESCE_CAP: usize = 16 * 1024;

#[derive(Debug)]
enum Reassembled {
    Shared(Bytes),
    Coalesced(BytesMut),
}

impl Reassembled {
    fn len(&self) -> usize {
        match self {
            Self::Shared(bytes) => bytes.len(),
            Self::Coalesced(bytes) => bytes.len(),
        }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Coalesced(bytes) => bytes.freeze(),
        }
    }
}

#[derive(Debug)]
pub(super) struct OutOfOrderQueue {
    entries: BTreeMap<u64, Reassembled>,
    max_segments: usize,
    /// Stream offset inside the most recently accepted out-of-order segment.
    latest_offset: Option<u64>,
    /// Cached RFC 2018 section 4 SACK spans `[start, end)` in stream offsets.
    sack_spans: [(u64, u64); 4],
    sack_count: u8,
}

impl OutOfOrderQueue {
    pub(super) fn new(max_segments: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_segments,
            latest_offset: None,
            sack_spans: [(0, 0); 4],
            sack_count: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn clear(&mut self) {
        self.entries = BTreeMap::new();
        self.latest_offset = None;
        self.sack_count = 0;
    }

    /// Inserts the non-overlapping parts of `data` (at stream offset `start`).
    pub(super) fn insert(&mut self, start: u64, data: Bytes) {
        if data.is_empty() || self.max_segments == 0 {
            return;
        }
        let end = start + data.len() as u64;
        let mut cursor = start;
        let mut first_accepted: Option<u64> = None;

        while cursor < end {
            if let Some((&off, held)) = self.entries.range(..=cursor).next_back() {
                let held_end = off + held.len() as u64;
                if held_end > cursor {
                    cursor = held_end;
                    continue;
                }
            }
            let gap_start = cursor;
            let gap_end = self
                .entries
                .range((Bound::Excluded(gap_start), Bound::Unbounded))
                .next()
                .map_or(end, |(&next_off, _)| next_off.min(end));
            let from = (gap_start - start) as usize;
            let to = (gap_end - start) as usize;
            if self.insert_gap(gap_start, gap_end, &data, from, to) {
                first_accepted.get_or_insert(gap_start);
            }
            cursor = gap_end;
        }

        if let Some(accepted_at) = first_accepted {
            self.latest_offset = Some(accepted_at);
            self.refresh_sack_cache();
        }
    }

    /// Pops and yields in-order slices starting at or before `*rcv_offset`,
    /// advancing `*rcv_offset` as bytes are yielded and refreshing the SACK
    /// cache once at the end.
    pub(super) fn drain_in_order(&mut self, rcv_offset: &mut u64, mut deliver: impl FnMut(Bytes)) {
        let mut changed = false;
        while let Some(entry) = self.entries.first_entry() {
            let offset = *entry.key();
            if offset > *rcv_offset {
                break;
            }
            changed = true;
            let held = entry.remove().into_bytes();
            let end = offset + held.len() as u64;
            if end > *rcv_offset {
                let skip = (*rcv_offset - offset) as usize;
                let tail = held.slice(skip..);
                *rcv_offset = end;
                deliver(tail);
            }
        }
        if changed {
            if self.latest_offset.is_some_and(|at| at < *rcv_offset) {
                self.latest_offset = None;
            }
            self.refresh_sack_cache();
        }
    }

    /// Returns up to four SACK blocks in `O(1)` with zero heap allocation.
    pub(super) fn sack_blocks(&self, rcv_nxt: Seq, rcv_offset: u64) -> SackBlocks {
        let mut blocks = SackBlocks::default();
        for &(start, end) in &self.sack_spans[..usize::from(self.sack_count)] {
            debug_assert!(start >= rcv_offset && end > start);
            let left = rcv_nxt.add((start - rcv_offset) as usize);
            let right = rcv_nxt.add((end - rcv_offset) as usize);
            blocks.push(left, right);
        }
        blocks
    }

    fn insert_gap(
        &mut self,
        gap_start: u64,
        gap_end: u64,
        data: &Bytes,
        from: usize,
        to: usize,
    ) -> bool {
        let gap_len = to - from;
        let slice = &data[from..to];

        if gap_len <= SMALL_PAYLOAD {
            let appended_to_prev = if let Some((&prev_off, Reassembled::Coalesced(prev_buf))) =
                self.entries.range_mut(..gap_start).next_back()
            {
                if prev_off + prev_buf.len() as u64 == gap_start
                    && prev_buf.len() + gap_len <= SMALL_COALESCE_CAP
                {
                    prev_buf.extend_from_slice(slice);
                    Some(prev_off)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(prev_off) = appended_to_prev {
                let prev_len = self.entries[&prev_off].len();
                let merge_next = matches!(
                    self.entries.get(&gap_end),
                    Some(Reassembled::Coalesced(next_buf))
                        if prev_len + next_buf.len() <= SMALL_COALESCE_CAP
                );
                if merge_next {
                    if let Some(Reassembled::Coalesced(next_buf)) = self.entries.remove(&gap_end) {
                        if let Some(Reassembled::Coalesced(prev_buf)) =
                            self.entries.get_mut(&prev_off)
                        {
                            prev_buf.extend_from_slice(&next_buf);
                        }
                    }
                }
                return true;
            }

            let merge_next = matches!(
                self.entries.get(&gap_end),
                Some(Reassembled::Coalesced(next_buf))
                    if gap_len + next_buf.len() <= SMALL_COALESCE_CAP
            );
            if merge_next {
                if let Some(Reassembled::Coalesced(next_buf)) = self.entries.remove(&gap_end) {
                    let mut merged = BytesMut::with_capacity(gap_len + next_buf.len());
                    merged.extend_from_slice(slice);
                    merged.extend_from_slice(&next_buf);
                    self.entries
                        .insert(gap_start, Reassembled::Coalesced(merged));
                    return true;
                }
            }
        }

        if self.entries.len() >= self.max_segments {
            let Some((&highest_start, _)) = self.entries.last_key_value() else {
                return false;
            };
            if gap_start < highest_start {
                self.entries.pop_last();
            } else {
                return false;
            }
        }

        let entry = if gap_len <= SMALL_PAYLOAD {
            Reassembled::Coalesced(BytesMut::from(slice))
        } else {
            Reassembled::Shared(data.slice(from..to))
        };
        self.entries.insert(gap_start, entry);
        true
    }

    fn refresh_sack_cache(&mut self) {
        self.sack_count = 0;
        if self.entries.is_empty() {
            self.latest_offset = None;
            return;
        }
        let target = self.latest_offset;
        let mut first_spans = [(0u64, 0u64); 4];
        let mut first_count = 0usize;
        let mut latest_span: Option<(u64, u64)> = None;

        let mut iter = self.entries.iter();
        let (&first_off, first_buf) = iter.next().expect("non-empty entries");
        let mut cur = (first_off, first_off + first_buf.len() as u64);

        for (&off, buf) in iter {
            let end = off + buf.len() as u64;
            if off <= cur.1 {
                cur.1 = cur.1.max(end);
                continue;
            }
            if target.is_some_and(|at| cur.0 <= at && at < cur.1) {
                latest_span = Some(cur);
            } else if first_count < 4 {
                first_spans[first_count] = cur;
                first_count += 1;
            }
            let enough_others = if latest_span.is_some() {
                first_count >= 3
            } else if target.is_none_or(|at| at < cur.0) {
                first_count >= 4
            } else {
                false
            };
            if enough_others {
                self.write_sack_spans(latest_span, &first_spans, first_count);
                return;
            }
            cur = (off, end);
        }

        if target.is_some_and(|at| cur.0 <= at && at < cur.1) {
            latest_span = Some(cur);
        } else if first_count < 4 {
            first_spans[first_count] = cur;
            first_count += 1;
        }
        self.write_sack_spans(latest_span, &first_spans, first_count);
    }

    fn write_sack_spans(
        &mut self,
        latest_span: Option<(u64, u64)>,
        first_spans: &[(u64, u64); 4],
        first_count: usize,
    ) {
        let mut out = 0usize;
        if let Some(span) = latest_span {
            self.sack_spans[0] = span;
            out = 1;
        }
        for &span in &first_spans[..first_count] {
            if out == 4 {
                break;
            }
            self.sack_spans[out] = span;
            out += 1;
        }
        self.sack_count = out as u8;
    }

    #[cfg(test)]
    fn segment_count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_small_segments_coalesce_and_keep_large_slices_zero_copy() {
        let mut queue = OutOfOrderQueue::new(4);

        // Twenty forward-order 200 B segments coalesce into a single entry.
        for i in 0..20u64 {
            queue.insert(1000 + i * 200, Bytes::from(vec![i as u8; 200]));
        }
        assert_eq!(queue.segment_count(), 1);

        // Prepending at the front and bridging two small runs also frees slots.
        queue.insert(700, Bytes::from(vec![0xaa; 100]));
        assert_eq!(queue.segment_count(), 2);
        queue.insert(800, Bytes::from(vec![0xbb; 200]));
        assert_eq!(queue.segment_count(), 1);
        assert_eq!(
            queue.sack_blocks(Seq(500), 0).as_slice(),
            &[(Seq(1200), Seq(5500))]
        );

        // A large segment (> SMALL_PAYLOAD) stays a zero-copy slice of `backing`.
        let backing = Bytes::from(vec![0xcc; 2048]);
        let backing_ptr = backing.as_ptr();
        queue.insert(6000, backing);
        assert_eq!(queue.segment_count(), 2);

        let mut rcv_offset = 700;
        let mut drained = Vec::new();
        queue.drain_in_order(&mut rcv_offset, |chunk| drained.push(chunk));
        assert_eq!(rcv_offset, 5000);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].len(), 4300);

        rcv_offset = 6000;
        let mut large_drained = Vec::new();
        queue.drain_in_order(&mut rcv_offset, |chunk| large_drained.push(chunk));
        assert_eq!(large_drained.len(), 1);
        assert_eq!(large_drained[0].as_ptr(), backing_ptr);
    }

    #[test]
    fn small_coalescing_splits_cleanly_at_cap_while_merging_sack_span() {
        let mut queue = OutOfOrderQueue::new(4);
        for i in 0..20u64 {
            queue.insert(100 + i * 1000, Bytes::from(vec![1u8; 1000]));
        }
        // 20_000 bytes split into a 16_000 B coalesced run + a 4_000 B run,
        // while SACK still reports one contiguous [100, 20_100) span.
        assert_eq!(queue.segment_count(), 2);
        assert_eq!(
            queue.sack_blocks(Seq(0), 0).as_slice(),
            &[(Seq(100), Seq(20_100))]
        );
    }

    #[test]
    fn lower_offset_hole_fill_evicts_highest_offset_tail_when_full() {
        let mut queue = OutOfOrderQueue::new(3);
        queue.insert(4000, Bytes::from(vec![1u8; 2000]));
        queue.insert(8000, Bytes::from(vec![2u8; 2000]));
        queue.insert(12000, Bytes::from(vec![3u8; 2000]));
        assert_eq!(queue.segment_count(), 3);

        // Higher-offset arrival beyond a full queue is dropped and must NOT
        // clobber `latest_offset` (RFC 2018 section 4 keeps 12000..14000 first).
        queue.insert(16000, Bytes::from(vec![4u8; 2000]));
        assert_eq!(
            queue.sack_blocks(Seq(1000), 0).as_slice(),
            &[
                (Seq(13000), Seq(15000)),
                (Seq(5000), Seq(7000)),
                (Seq(9000), Seq(11000)),
            ]
        );

        // Lower-offset hole-filling segment evicts 12000..14000 and merges into
        // the contiguous SACK span [2000, 6000), which becomes the first block.
        queue.insert(2000, Bytes::from(vec![5u8; 2000]));
        assert_eq!(queue.segment_count(), 3);
        assert_eq!(
            queue.sack_blocks(Seq(1000), 0).as_slice(),
            &[(Seq(3000), Seq(7000)), (Seq(9000), Seq(11000))]
        );
    }

    #[test]
    fn sack_blocks_follow_rfc_2018_latest_arrival_ordering_and_cap_at_four() {
        let mut queue = OutOfOrderQueue::new(16);
        for i in 0..6u64 {
            queue.insert(1000 + i * 500, Bytes::from(vec![i as u8; 200]));
        }
        // Latest arrival is span 5 ([3500, 3700)), followed by the first three.
        assert_eq!(
            queue.sack_blocks(Seq(100), 0).as_slice(),
            &[
                (Seq(3600), Seq(3800)),
                (Seq(1100), Seq(1300)),
                (Seq(1600), Seq(1800)),
                (Seq(2100), Seq(2300)),
            ]
        );

        // Draining past the first span shifts `rcv_offset` and updates SACKs.
        let mut rcv_offset = 1000;
        queue.drain_in_order(&mut rcv_offset, |_| {});
        assert_eq!(rcv_offset, 1200);
        assert_eq!(
            queue.sack_blocks(Seq(1300), rcv_offset).as_slice(),
            &[
                (Seq(3600), Seq(3800)),
                (Seq(1600), Seq(1800)),
                (Seq(2100), Seq(2300)),
                (Seq(2600), Seq(2800)),
            ]
        );
    }

    #[test]
    fn duplicate_and_overlapping_segments_keep_only_missing_bytes() {
        let mut queue = OutOfOrderQueue::new(8);
        queue.insert(100, Bytes::copy_from_slice(b"bcde"));
        queue.insert(108, Bytes::copy_from_slice(b"jklm"));
        assert_eq!(
            queue.sack_blocks(Seq(0), 0).as_slice(),
            &[(Seq(108), Seq(112)), (Seq(100), Seq(104))]
        );

        // Pure duplicate of [100, 104) accepts zero new bytes, so [108, 112)
        // stays the first SACK block and no duplicate bytes are stored.
        queue.insert(100, Bytes::copy_from_slice(b"XXXX"));
        assert_eq!(
            queue.sack_blocks(Seq(0), 0).as_slice(),
            &[(Seq(108), Seq(112)), (Seq(100), Seq(104))]
        );

        // Overlapping segment [99, 113) fills only the missing gaps around the
        // held slices without overwriting them.
        queue.insert(99, Bytes::copy_from_slice(b"a____fghi____n"));
        assert_eq!(
            queue.sack_blocks(Seq(0), 0).as_slice(),
            &[(Seq(99), Seq(113))]
        );

        let mut rcv_offset = 99;
        let mut out = Vec::new();
        queue.drain_in_order(&mut rcv_offset, |chunk| out.extend_from_slice(&chunk));
        assert_eq!(out, b"abcdefghijklmn");
        assert!(queue.is_empty());
        assert!(queue.sack_blocks(Seq(113), rcv_offset).is_empty());
    }
}
