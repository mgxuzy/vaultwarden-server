#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![allow(clippy::manual_range_contains, clippy::byte_char_slices, clippy::needless_range_loop, clippy::manual_is_multiple_of)]
use vstd::prelude::*;

verus! {

pub const FRAME_MAGIC: [u8; 4] = [b'V', b'W', b'D', b'1'];
pub const FRAME_HDR_LEN: usize = 17;
pub const FRAME_TAG_LEN: usize = 16;
pub const FRAME_MIN_LEN: usize = FRAME_HDR_LEN + FRAME_TAG_LEN;
pub const FLAG_RAW: u8 = 0;
pub const FLAG_LZ4: u8 = 1;
pub const MAX_PREV_DBS: usize = 3;
pub const MULTIPART_MAX_BYTES: usize = 5 * 1024 * 1024;
pub const RESUMABLE_CHUNK_ALIGN: usize = 262_144;
pub const DEFAULT_RESUMABLE_CHUNK: usize = 4_194_304;
pub const ORPHAN_SWEEP_INTERVAL: u64 = 64;

const MIN_TWO_SEGS_LEN: usize = 3;
pub const ATT_PREFIX_LEN: usize = 12;
pub const SENDS_PREFIX_LEN: usize = 6;
pub const ATT_ROUTE_LEN: usize = 13;
pub const SENDS_ROUTE_LEN: usize = 11;
pub const ATT_PREFIX: [u8; ATT_PREFIX_LEN] = [b'a', b't', b't', b'a', b'c', b'h', b'm', b'e', b'n', b't', b's', b'/'];
pub const SENDS_PREFIX: [u8; SENDS_PREFIX_LEN] = [b's', b'e', b'n', b'd', b's', b'/'];
pub const ATT_ROUTE: [u8; ATT_ROUTE_LEN] = [b'/', b'a', b't', b't', b'a', b'c', b'h', b'm', b'e', b'n', b't', b's', b'/'];
pub const SENDS_ROUTE: [u8; SENDS_ROUTE_LEN] = [b'/', b'a', b'p', b'i', b'/', b's', b'e', b'n', b'd', b's', b'/'];
const ATT_MIN_KEY_LEN: usize = ATT_PREFIX_LEN + MIN_TWO_SEGS_LEN;
const SENDS_MIN_KEY_LEN: usize = SENDS_PREFIX_LEN + MIN_TWO_SEGS_LEN;
const ATT_MIN_ROUTE_LEN: usize = ATT_ROUTE_LEN + MIN_TWO_SEGS_LEN;
const SENDS_MIN_ROUTE_LEN: usize = SENDS_ROUTE_LEN + MIN_TWO_SEGS_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub flags: u8,
    pub epoch: u64,
    pub seq: u32,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockTransition {
    pub next_locked: bool,
    pub should_respawn: bool,
}

pub open spec fn spec_u64_byte(v: u64, i: int) -> u8 {
    ((v >> ((i * 8) as u64)) & 0xffu64) as u8
}

pub open spec fn spec_u32_byte(v: u32, i: int) -> u8 {
    ((v >> ((i * 8) as u32)) & 0xffu32) as u8
}

pub open spec fn spec_le_u64(s: Seq<u8>, off: int) -> u64 {
    (s[off] as u64)
        | ((s[off + 1] as u64) << 8)
        | ((s[off + 2] as u64) << 16)
        | ((s[off + 3] as u64) << 24)
        | ((s[off + 4] as u64) << 32)
        | ((s[off + 5] as u64) << 40)
        | ((s[off + 6] as u64) << 48)
        | ((s[off + 7] as u64) << 56)
}

pub open spec fn spec_le_u32(s: Seq<u8>, off: int) -> u32 {
    (s[off] as u32)
        | ((s[off + 1] as u32) << 8)
        | ((s[off + 2] as u32) << 16)
        | ((s[off + 3] as u32) << 24)
}

pub open spec fn spec_nonce(epoch: u64, seq: u32) -> Seq<u8> {
    seq![
        spec_u64_byte(epoch, 0), spec_u64_byte(epoch, 1), spec_u64_byte(epoch, 2), spec_u64_byte(epoch, 3),
        spec_u64_byte(epoch, 4), spec_u64_byte(epoch, 5), spec_u64_byte(epoch, 6), spec_u64_byte(epoch, 7),
        spec_u32_byte(seq, 0), spec_u32_byte(seq, 1), spec_u32_byte(seq, 2), spec_u32_byte(seq, 3),
    ]
}

pub open spec fn spec_header(flags: u8, epoch: u64, seq: u32) -> Seq<u8> {
    seq![
        FRAME_MAGIC[0], FRAME_MAGIC[1], FRAME_MAGIC[2], FRAME_MAGIC[3], flags,
        spec_u64_byte(epoch, 0), spec_u64_byte(epoch, 1), spec_u64_byte(epoch, 2), spec_u64_byte(epoch, 3),
        spec_u64_byte(epoch, 4), spec_u64_byte(epoch, 5), spec_u64_byte(epoch, 6), spec_u64_byte(epoch, 7),
        spec_u32_byte(seq, 0), spec_u32_byte(seq, 1), spec_u32_byte(seq, 2), spec_u32_byte(seq, 3),
    ]
}

pub open spec fn spec_is_safe_seg_byte(b: u8) -> bool {
    (b'0' <= b && b <= b'9')
        || (b'A' <= b && b <= b'Z')
        || (b'a' <= b && b <= b'z')
        || b == b'-'
        || b == b'_'
        || b == b'.'
}

pub open spec fn spec_valid_seg(s: Seq<u8>) -> bool {
    &&& s.len() >= 1
    &&& s != seq![b'.']
    &&& s != seq![b'.', b'.']
    &&& forall|i: int| 0 <= i < s.len() ==> spec_is_safe_seg_byte(#[trigger] s[i])
}

pub open spec fn spec_prefix_att() -> Seq<u8> {
    ATT_PREFIX@
}

pub open spec fn spec_prefix_sends() -> Seq<u8> {
    SENDS_PREFIX@
}

pub open spec fn spec_valid_two_segs(tail: Seq<u8>) -> bool {
    exists|slash: int|
        0 < slash < tail.len()
            && #[trigger] tail[slash] == b'/'
            && spec_valid_seg(tail.subrange(0, slash))
            && spec_valid_seg(tail.subrange(slash + 1, tail.len() as int))
}

pub open spec fn spec_valid_blob_key(k: Seq<u8>) -> bool {
    (k.len() > ATT_PREFIX_LEN && k.subrange(0, ATT_PREFIX_LEN as int) == spec_prefix_att() && spec_valid_two_segs(k.subrange(ATT_PREFIX_LEN as int, k.len() as int)))
        || (k.len() > SENDS_PREFIX_LEN && k.subrange(0, SENDS_PREFIX_LEN as int) == spec_prefix_sends() && spec_valid_two_segs(k.subrange(SENDS_PREFIX_LEN as int, k.len() as int)))
}

proof fn lemma_le_u64_roundtrip(v: u64)
    ensures
        spec_le_u64(
            seq![
                spec_u64_byte(v, 0), spec_u64_byte(v, 1), spec_u64_byte(v, 2), spec_u64_byte(v, 3),
                spec_u64_byte(v, 4), spec_u64_byte(v, 5), spec_u64_byte(v, 6), spec_u64_byte(v, 7),
            ],
            0,
        ) == v,
{
    let b0 = ((v >> 0u64) & 0xffu64) as u8;
    let b1 = ((v >> 8u64) & 0xffu64) as u8;
    let b2 = ((v >> 16u64) & 0xffu64) as u8;
    let b3 = ((v >> 24u64) & 0xffu64) as u8;
    let b4 = ((v >> 32u64) & 0xffu64) as u8;
    let b5 = ((v >> 40u64) & 0xffu64) as u8;
    let b6 = ((v >> 48u64) & 0xffu64) as u8;
    let b7 = ((v >> 56u64) & 0xffu64) as u8;
    assert(
        ((b0 as u64)
            | ((b1 as u64) << 8)
            | ((b2 as u64) << 16)
            | ((b3 as u64) << 24)
            | ((b4 as u64) << 32)
            | ((b5 as u64) << 40)
            | ((b6 as u64) << 48)
            | ((b7 as u64) << 56)) == v
    ) by (bit_vector)
        requires
            b0 == ((v >> 0u64) & 0xffu64) as u8,
            b1 == ((v >> 8u64) & 0xffu64) as u8,
            b2 == ((v >> 16u64) & 0xffu64) as u8,
            b3 == ((v >> 24u64) & 0xffu64) as u8,
            b4 == ((v >> 32u64) & 0xffu64) as u8,
            b5 == ((v >> 40u64) & 0xffu64) as u8,
            b6 == ((v >> 48u64) & 0xffu64) as u8,
            b7 == ((v >> 56u64) & 0xffu64) as u8;
}

proof fn lemma_le_u32_roundtrip(v: u32)
    ensures
        spec_le_u32(
            seq![
                spec_u32_byte(v, 0), spec_u32_byte(v, 1), spec_u32_byte(v, 2), spec_u32_byte(v, 3),
            ],
            0,
        ) == v,
{
    let b0 = ((v >> 0u32) & 0xffu32) as u8;
    let b1 = ((v >> 8u32) & 0xffu32) as u8;
    let b2 = ((v >> 16u32) & 0xffu32) as u8;
    let b3 = ((v >> 24u32) & 0xffu32) as u8;
    assert(
        ((b0 as u32)
            | ((b1 as u32) << 8)
            | ((b2 as u32) << 16)
            | ((b3 as u32) << 24)) == v
    ) by (bit_vector)
        requires
            b0 == ((v >> 0u32) & 0xffu32) as u8,
            b1 == ((v >> 8u32) & 0xffu32) as u8,
            b2 == ((v >> 16u32) & 0xffu32) as u8,
            b3 == ((v >> 24u32) & 0xffu32) as u8;
}

/// Proves AES-256-GCM 96-bit nonce construction `(epoch, seq) -> [u8; 12]` is strictly injective.
pub proof fn lemma_nonce_injective(g1: u64, s1: u32, g2: u64, s2: u32)
    requires
        spec_nonce(g1, s1) == spec_nonce(g2, s2),
    ensures
        g1 == g2 && s1 == s2,
{
    lemma_le_u64_roundtrip(g1);
    lemma_le_u64_roundtrip(g2);
    lemma_le_u32_roundtrip(s1);
    lemma_le_u32_roundtrip(s2);
    let n1 = spec_nonce(g1, s1);
    let n2 = spec_nonce(g2, s2);
    assert(n1.subrange(0, 8) =~= n2.subrange(0, 8));
    assert(n1.subrange(8, 12) =~= n2.subrange(8, 12));
    assert(spec_le_u64(n1, 0) == g1);
    assert(spec_le_u64(n2, 0) == g2);
    assert(spec_le_u32(n1, 8) == s1);
    assert(spec_le_u32(n2, 8) == s2);
}

/// Proves any encoded header round-trips through `spec_le_u64` / `spec_le_u32` identically.
pub proof fn lemma_header_roundtrip(flags: u8, epoch: u64, seq: u32)
    requires
        flags <= FLAG_LZ4,
    ensures
        spec_header(flags, epoch, seq)[4] == flags,
        spec_le_u64(spec_header(flags, epoch, seq), 5) == epoch,
        spec_le_u32(spec_header(flags, epoch, seq), 13) == seq,
{
    lemma_le_u64_roundtrip(epoch);
    lemma_le_u32_roundtrip(seq);
    let h = spec_header(flags, epoch, seq);
    assert(spec_le_u64(h, 5) == epoch);
    assert(spec_le_u32(h, 13) == seq);
}

/// Proves any valid `<seg1>/<seg2>` suffix has length at least 3 (`"a/b"`).
proof fn lemma_two_segs_min_len(tail: Seq<u8>)
    requires
        spec_valid_two_segs(tail),
    ensures
        tail.len() >= 3,
{
    let s = choose|s: int|
        0 < s < tail.len()
            && #[trigger] tail[s] == b'/'
            && spec_valid_seg(tail.subrange(0, s))
            && spec_valid_seg(tail.subrange(s + 1, tail.len() as int));
    assert(tail.subrange(0, s).len() >= 1 && tail.subrange(s + 1, tail.len() as int).len() >= 1);
}

/// Proves `DEFAULT_RESUMABLE_CHUNK` (4 MiB) satisfies Google Drive's 256 KiB alignment invariant.
pub proof fn lemma_default_resumable_chunk_aligned()
    ensures
        DEFAULT_RESUMABLE_CHUNK >= RESUMABLE_CHUNK_ALIGN,
        (DEFAULT_RESUMABLE_CHUNK as int) % (RESUMABLE_CHUNK_ALIGN as int) == 0,
{
}

} // verus!

#[cfg(not(verus_keep_ghost))]
pub const BLOB_ROOTS: [&str; 2] = ["attachments", "sends"];

/// Checked monotonic epoch increment (never wraps, preserving AES-GCM nonce uniqueness).
#[verus_spec(res =>
    ensures
        match res {
            Some(n) => epoch < u64::MAX && n == epoch + 1,
            None => epoch == u64::MAX,
        }
)]
pub fn next_epoch(epoch: u64) -> Option<u64> {
    epoch.checked_add(1)
}

/// Builds a deterministic 96-bit AES-256-GCM nonce `epoch(LE) || seq(LE)`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(nonce =>
    ensures
        nonce@ == spec_nonce(epoch, seq),
)]
pub fn make_nonce(epoch: u64, seq: u32) -> [u8; 12] {
    proof! {
        assert(
            (epoch & 0xffu64) <= 0xffu64
                && ((epoch >> 8u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 16u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 24u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 32u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 40u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 48u64) & 0xffu64) <= 0xffu64
                && ((epoch >> 56u64) & 0xffu64) <= 0xffu64
                && (epoch & 0xffu64) == ((epoch >> 0u64) & 0xffu64)
        ) by (bit_vector);
        assert(
            (seq & 0xffu32) <= 0xffu32
                && ((seq >> 8u32) & 0xffu32) <= 0xffu32
                && ((seq >> 16u32) & 0xffu32) <= 0xffu32
                && ((seq >> 24u32) & 0xffu32) <= 0xffu32
                && (seq & 0xffu32) == ((seq >> 0u32) & 0xffu32)
        ) by (bit_vector);
    }
    let out = [
        (epoch & 0xffu64) as u8,
        ((epoch >> 8u64) & 0xffu64) as u8,
        ((epoch >> 16u64) & 0xffu64) as u8,
        ((epoch >> 24u64) & 0xffu64) as u8,
        ((epoch >> 32u64) & 0xffu64) as u8,
        ((epoch >> 40u64) & 0xffu64) as u8,
        ((epoch >> 48u64) & 0xffu64) as u8,
        ((epoch >> 56u64) & 0xffu64) as u8,
        (seq & 0xffu32) as u8,
        ((seq >> 8u32) & 0xffu32) as u8,
        ((seq >> 16u32) & 0xffu32) as u8,
        ((seq >> 24u32) & 0xffu32) as u8,
    ];
    proof! {
        assert(out@ =~= spec_nonce(epoch, seq));
    }
    out
}

/// Encodes the 17-byte authenticated frame header `VWD1 | flags | epoch(LE) | seq(LE)`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    ensures
        match res {
            Some(h) => flags <= FLAG_LZ4 && h@ == spec_header(flags, epoch, seq),
            None => flags > FLAG_LZ4,
        }
)]
pub fn encode_header(flags: u8, epoch: u64, seq: u32) -> Option<[u8; FRAME_HDR_LEN]> {
    if flags > FLAG_LZ4 {
        return None;
    }
    let n = make_nonce(epoch, seq);
    let h = [
        FRAME_MAGIC[0], FRAME_MAGIC[1], FRAME_MAGIC[2], FRAME_MAGIC[3], flags,
        n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7],
        n[8], n[9], n[10], n[11],
    ];
    proof! {
        assert(h@ =~= spec_header(flags, epoch, seq));
    }
    Some(h)
}

/// Parses and validates a 17-byte header + trailing 16-byte tag framing of an AEAD blob.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    ensures
        match res {
            Some(h) => {
                &&& frame@.len() >= FRAME_MIN_LEN
                &&& frame@.subrange(0, 4) == FRAME_MAGIC@
                &&& h.flags == frame@[4]
                &&& h.flags <= FLAG_LZ4
                &&& h.epoch == spec_le_u64(frame@, 5)
                &&& h.seq == spec_le_u32(frame@, 13)
                &&& h.payload_len == frame@.len() - FRAME_MIN_LEN
            }
            None => {
                ||| frame@.len() < FRAME_MIN_LEN
                ||| frame@.subrange(0, 4) != FRAME_MAGIC@
                ||| frame@[4] > FLAG_LZ4
            }
        }
)]
pub fn decode_header(frame: &[u8]) -> Option<FrameHeader> {
    if frame.len() < FRAME_MIN_LEN {
        return None;
    }
    if frame[..4] != *FRAME_MAGIC.as_slice() {
        proof! { assert(frame@.subrange(0, 4) != FRAME_MAGIC@); }
        return None;
    }
    proof! { assert(frame@.subrange(0, 4) =~= FRAME_MAGIC@); }
    let flags = frame[4];
    if flags > FLAG_LZ4 {
        return None;
    }
    let b5 = frame[5] as u64;
    let b6 = frame[6] as u64;
    let b7 = frame[7] as u64;
    let b8 = frame[8] as u64;
    let b9 = frame[9] as u64;
    let b10 = frame[10] as u64;
    let b11 = frame[11] as u64;
    let b12 = frame[12] as u64;
    proof! {
        assert(
            b5 + (b6 << 8) + (b7 << 16) + (b8 << 24) + (b9 << 32) + (b10 << 40) + (b11 << 48) + (b12 << 56)
                == (b5 | (b6 << 8) | (b7 << 16) | (b8 << 24) | (b9 << 32) | (b10 << 40) | (b11 << 48) | (b12 << 56))
                && (b5 as int) + ((b6 << 8) as int) + ((b7 << 16) as int) + ((b8 << 24) as int)
                    + ((b9 << 32) as int) + ((b10 << 40) as int) + ((b11 << 48) as int) + ((b12 << 56) as int)
                    <= u64::MAX as int
        ) by (bit_vector)
            requires
                b5 <= 0xffu64, b6 <= 0xffu64, b7 <= 0xffu64, b8 <= 0xffu64,
                b9 <= 0xffu64, b10 <= 0xffu64, b11 <= 0xffu64, b12 <= 0xffu64;
    }
    let epoch = b5
        + (b6 << 8)
        + (b7 << 16)
        + (b8 << 24)
        + (b9 << 32)
        + (b10 << 40)
        + (b11 << 48)
        + (b12 << 56);
    let s0 = frame[13] as u32;
    let s1 = frame[14] as u32;
    let s2 = frame[15] as u32;
    let s3 = frame[16] as u32;
    proof! {
        assert(
            s0 + (s1 << 8) + (s2 << 16) + (s3 << 24)
                == (s0 | (s1 << 8) | (s2 << 16) | (s3 << 24))
                && (s0 as int) + ((s1 << 8) as int) + ((s2 << 16) as int) + ((s3 << 24) as int)
                    <= u32::MAX as int
        ) by (bit_vector)
            requires s0 <= 0xffu32, s1 <= 0xffu32, s2 <= 0xffu32, s3 <= 0xffu32;
    }
    let seq = s0 + (s1 << 8) + (s2 << 16) + (s3 << 24);
    Some(FrameHeader { flags, epoch, seq, payload_len: frame.len() - FRAME_MIN_LEN })
}

/// Only store LZ4 output when it strictly shrinks the payload (zero expansion guarantee).
#[verus_spec(use_lz4 =>
    ensures
        use_lz4 <==> lz4_len < raw_len,
)]
pub fn should_compress(raw_len: usize, lz4_len: usize) -> bool {
    lz4_len < raw_len
}

/// Computes the next Drive resumable upload chunk end, guaranteeing 256 KiB alignment on non-final chunks.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    ensures
        match res {
            Some(end) => {
                &&& offset < total
                &&& max_chunk >= RESUMABLE_CHUNK_ALIGN
                &&& offset < end <= total
                &&& end - offset <= max_chunk
                &&& (end < total ==> ((end - offset) % (RESUMABLE_CHUNK_ALIGN as int) == 0
                    && end - offset == (max_chunk / RESUMABLE_CHUNK_ALIGN) * RESUMABLE_CHUNK_ALIGN))
            }
            None => offset >= total || max_chunk < RESUMABLE_CHUNK_ALIGN,
        }
)]
pub fn resumable_chunk_end(offset: usize, total: usize, max_chunk: usize) -> Option<usize> {
    if offset >= total || max_chunk < RESUMABLE_CHUNK_ALIGN {
        return None;
    }
    let step = (max_chunk / RESUMABLE_CHUNK_ALIGN) * RESUMABLE_CHUNK_ALIGN;
    proof! {
        assert(
            step >= RESUMABLE_CHUNK_ALIGN
                && step <= max_chunk
                && (step as int) % (RESUMABLE_CHUNK_ALIGN as int) == 0
        ) by (nonlinear_arith)
            requires
                max_chunk >= RESUMABLE_CHUNK_ALIGN,
                step == (max_chunk / RESUMABLE_CHUNK_ALIGN) * RESUMABLE_CHUNK_ALIGN;
    }
    let rem = total - offset;
    if rem <= step {
        Some(total)
    } else {
        Some(offset + step)
    }
}

/// Number of oldest backup IDs to prune so the history ring stays bounded by `max_keep`.
#[verus_spec(n =>
    ensures
        len > max_keep ==> n == len - max_keep,
        len <= max_keep ==> n == 0,
        len - n <= max_keep,
)]
pub fn prune_count(len: usize, max_keep: usize) -> usize {
    len.saturating_sub(max_keep)
}

/// Periodic Drive orphan sweep trigger (every `ORPHAN_SWEEP_INTERVAL` epochs, never at 0).
#[verus_spec(sweep =>
    ensures
        sweep <==> (epoch > 0 && epoch % ORPHAN_SWEEP_INTERVAL == 0),
)]
pub fn should_sweep_orphans(epoch: u64) -> bool {
    epoch > 0 && epoch % ORPHAN_SWEEP_INTERVAL == 0
}

/// Monotonic auto-lock state machine: once locked, never unlocks; respawns at most once when unoverridden.
#[verus_spec(t =>
    ensures
        was_locked ==> t.next_locked,
        t.next_locked <==> (was_locked || lock_on_write),
        t.should_respawn <==> (!was_locked && t.next_locked && !has_signups_override),
        was_locked ==> !t.should_respawn,
)]
pub fn transition_lock(was_locked: bool, lock_on_write: bool, has_signups_override: bool) -> LockTransition {
    LockTransition {
        next_locked: was_locked || lock_on_write,
        should_respawn: !was_locked && lock_on_write && !has_signups_override,
    }
}

#[verus_spec(ok =>
    ensures
        ok <==> spec_is_safe_seg_byte(b),
)]
pub fn is_safe_seg_byte(b: u8) -> bool {
    (b'0' <= b && b <= b'9')
        || (b'A' <= b && b <= b'Z')
        || (b'a' <= b && b <= b'z')
        || b == b'-'
        || b == b'_'
        || b == b'.'
}

/// Validates a single path segment: non-empty, safe ASCII filename chars only, and neither `.` nor `..`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(ok =>
    ensures
        ok <==> spec_valid_seg(seg@),
)]
pub fn is_valid_seg(seg: &[u8]) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.len() == 1 && seg[0] == b'.' {
        proof! { assert(seg@ =~= seq![b'.']); }
        return false;
    }
    if seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.' {
        proof! { assert(seg@ =~= seq![b'.', b'.']); }
        return false;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            forall|k: int| 0 <= k < i as int ==> spec_is_safe_seg_byte(#[trigger] seg@[k]),
    ))]
    for i in 0..seg.len() {
        if !is_safe_seg_byte(seg[i]) {
            return false;
        }
    }
    true
}

#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(ok =>
    ensures
        ok <==> spec_valid_two_segs(tail@),
)]
fn is_valid_two_segs(tail: &[u8]) -> bool {
    let mut slash = tail.len();
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            slash <= tail@.len(),
            slash < tail@.len() ==> (slash < i && tail@[slash as int] == b'/' && forall|k: int| (slash as int) < k < (i as int) ==> #[trigger] tail@[k] != b'/'),
            slash == tail@.len() ==> forall|k: int| 0 <= k < i as int ==> #[trigger] tail@[k] != b'/',
    ))]
    for i in 0..tail.len() {
        if tail[i] == b'/' {
            slash = i;
        }
    }
    if slash == 0 || slash >= tail.len() {
        proof! {
            if slash == 0 && tail@.len() > 0 {
                assert(tail@[0] == b'/');
                assert forall|s: int| 0 < s < tail@.len() && #[trigger] tail@[s] == b'/' implies false by {};
            }
        }
        return false;
    }
    let a = &tail[..slash];
    let b = &tail[slash + 1..];
    let ok = is_valid_seg(a) && is_valid_seg(b);
    proof! {
        assert(a@ =~= tail@.subrange(0, slash as int));
        assert(b@ =~= tail@.subrange(slash as int + 1, tail@.len() as int));
        if !ok {
            assert forall|s: int| 0 < s < tail@.len() && #[trigger] tail@[s] == b'/'
                implies !(spec_valid_seg(tail@.subrange(0, s)) && spec_valid_seg(tail@.subrange(s + 1, tail@.len() as int)))
            by {
                if s < slash as int {
                    assert(tail@.subrange(s + 1, tail@.len() as int)[slash as int - s - 1] == b'/');
                    assert(!spec_is_safe_seg_byte(b'/'));
                }
            };
        }
    }
    ok
}

/// Validates a relative Drive-backed blob path (`attachments/<id>/<id>` or `sends/<id>/<id>`),
/// proving directory traversal (`..`, `.`, `\0`, extra `/`, or other roots) is impossible.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(ok =>
    ensures
        ok <==> spec_valid_blob_key(key@),
)]
pub fn is_valid_blob_key(key: &[u8]) -> bool {
    if key.len() >= ATT_MIN_KEY_LEN && key[..ATT_PREFIX_LEN] == *ATT_PREFIX.as_slice() {
        let tail = &key[ATT_PREFIX_LEN..];
        let ok = is_valid_two_segs(tail);
        proof! {
            assert(key@.subrange(0, ATT_PREFIX_LEN as int) =~= spec_prefix_att());
            assert(tail@ =~= key@.subrange(ATT_PREFIX_LEN as int, key@.len() as int));
            assert(key@[0] == b'a');
        }
        return ok;
    }
    if key.len() >= SENDS_MIN_KEY_LEN && key[..SENDS_PREFIX_LEN] == *SENDS_PREFIX.as_slice() {
        let tail = &key[SENDS_PREFIX_LEN..];
        let ok = is_valid_two_segs(tail);
        proof! {
            assert(key@.subrange(0, SENDS_PREFIX_LEN as int) =~= spec_prefix_sends());
            assert(tail@ =~= key@.subrange(SENDS_PREFIX_LEN as int, key@.len() as int));
            assert(key@[0] == b's');
        }
        return ok;
    }
    proof! {
        if key@.len() > ATT_PREFIX_LEN && key@.subrange(0, ATT_PREFIX_LEN as int) == spec_prefix_att() {
            assert(key@.subrange(0, ATT_PREFIX_LEN as int) =~= ATT_PREFIX@);
            if spec_valid_two_segs(key@.subrange(ATT_PREFIX_LEN as int, key@.len() as int)) {
                lemma_two_segs_min_len(key@.subrange(ATT_PREFIX_LEN as int, key@.len() as int));
            }
        }
        if key@.len() > SENDS_PREFIX_LEN && key@.subrange(0, SENDS_PREFIX_LEN as int) == spec_prefix_sends() {
            assert(key@.subrange(0, SENDS_PREFIX_LEN as int) =~= SENDS_PREFIX@);
            if spec_valid_two_segs(key@.subrange(SENDS_PREFIX_LEN as int, key@.len() as int)) {
                lemma_two_segs_min_len(key@.subrange(SENDS_PREFIX_LEN as int, key@.len() as int));
            }
        }
    }
    false
}

/// Maps Vaultwarden 1.38.0 blob download URI paths directly to validated relative disk keys:
/// - `/attachments/<cid>/<fid>` -> `Some("attachments/<cid>/<fid>")`
/// - `/api/sends/<sid>/<fid>` -> `Some("sends/<sid>/<fid>")`
///
/// Rejects all other routes and any traversal path.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    ensures
        match res {
            Some(k) => {
                &&& spec_valid_blob_key(k@)
                &&& ((path@.len() > ATT_ROUTE_LEN && path@[0] == b'/' && k@ == path@.subrange(1, path@.len() as int) && k@.subrange(0, ATT_PREFIX_LEN as int) == spec_prefix_att())
                    || (path@.len() > SENDS_ROUTE_LEN && path@.subrange(0, 5) == seq![b'/', b'a', b'p', b'i', b'/'] && k@ == path@.subrange(5, path@.len() as int) && k@.subrange(0, SENDS_PREFIX_LEN as int) == spec_prefix_sends()))
            }
            None => {
                &&& !(path@.len() > ATT_ROUTE_LEN && path@[0] == b'/' && path@.subrange(1, ATT_ROUTE_LEN as int) == spec_prefix_att() && spec_valid_blob_key(path@.subrange(1, path@.len() as int)))
                &&& !(path@.len() > SENDS_ROUTE_LEN && path@.subrange(0, 5) == seq![b'/', b'a', b'p', b'i', b'/'] && path@.subrange(5, SENDS_ROUTE_LEN as int) == spec_prefix_sends() && spec_valid_blob_key(path@.subrange(5, path@.len() as int)))
            }
        }
)]
pub fn blob_key_from_path(path: &[u8]) -> Option<&[u8]> {
    if path.len() >= ATT_MIN_ROUTE_LEN && path[..ATT_ROUTE_LEN] == *ATT_ROUTE.as_slice() {
        if is_valid_two_segs(&path[ATT_ROUTE_LEN..]) {
            let rel = &path[1..];
            proof! {
                assert(rel@ =~= path@.subrange(1, path@.len() as int));
                assert(rel@.subrange(0, ATT_PREFIX_LEN as int) =~= spec_prefix_att());
                assert(rel@.subrange(ATT_PREFIX_LEN as int, rel@.len() as int) =~= path@.subrange(ATT_ROUTE_LEN as int, path@.len() as int));
            }
            return Some(rel);
        }
        proof! {
            let rel = path@.subrange(1, path@.len() as int);
            assert(rel.subrange(ATT_PREFIX_LEN as int, rel.len() as int) =~= path@.subrange(ATT_ROUTE_LEN as int, path@.len() as int));
            assert(path@[1] == b'a' && path@[2] == b't');
        }
        return None;
    }
    if path.len() >= SENDS_MIN_ROUTE_LEN && path[..SENDS_ROUTE_LEN] == *SENDS_ROUTE.as_slice() {
        if is_valid_two_segs(&path[SENDS_ROUTE_LEN..]) {
            let rel = &path[5..];
            proof! {
                assert(path@.subrange(0, 5) =~= seq![b'/', b'a', b'p', b'i', b'/']);
                assert(rel@ =~= path@.subrange(5, path@.len() as int));
                assert(rel@.subrange(0, SENDS_PREFIX_LEN as int) =~= spec_prefix_sends());
                assert(rel@.subrange(SENDS_PREFIX_LEN as int, rel@.len() as int) =~= path@.subrange(SENDS_ROUTE_LEN as int, path@.len() as int));
            }
            return Some(rel);
        }
        proof! {
            let rel = path@.subrange(5, path@.len() as int);
            assert(rel.subrange(SENDS_PREFIX_LEN as int, rel.len() as int) =~= path@.subrange(SENDS_ROUTE_LEN as int, path@.len() as int));
            assert(path@[1] == b'a' && path@[2] == b'p');
        }
        return None;
    }
    proof! {
        if path@.len() > ATT_ROUTE_LEN && path@[0] == b'/' && path@.subrange(1, ATT_ROUTE_LEN as int) == spec_prefix_att() {
            assert(path@.subrange(0, ATT_ROUTE_LEN as int) =~= ATT_ROUTE@);
            let rel = path@.subrange(1, path@.len() as int);
            if spec_valid_blob_key(rel) {
                assert(rel[0] == b'a');
                lemma_two_segs_min_len(rel.subrange(ATT_PREFIX_LEN as int, rel.len() as int));
            }
        }
        if path@.len() > SENDS_ROUTE_LEN && path@.subrange(0, 5) == seq![b'/', b'a', b'p', b'i', b'/'] && path@.subrange(5, SENDS_ROUTE_LEN as int) == spec_prefix_sends() {
            assert(path@.subrange(0, SENDS_ROUTE_LEN as int) =~= SENDS_ROUTE@);
            let rel = path@.subrange(5, path@.len() as int);
            if spec_valid_blob_key(rel) {
                assert(rel[0] == b's');
                lemma_two_segs_min_len(rel.subrange(SENDS_PREFIX_LEN as int, rel.len() as int));
            }
        }
    }
    None
}
